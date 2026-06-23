//! Best-effort detection of the OS's currently configured DNS resolver.
//!
//! Used by the Settings screen to surface the system resolver to the user. The
//! detected address is informational only — never silently used by the
//! transport, since the whole reason for this app is networks where the system
//! resolver may be exactly what's blocking us.

use std::error::Error;
use std::fmt;
use std::net::IpAddr;

#[derive(Debug, Clone)]
pub struct SystemResolver {
    /// e.g. `"192.168.1.1:53"` or `"127.0.0.53:53"`.
    pub address: String,
    /// True if the resolver IP is in `127.0.0.0/8` or `::1` — UI uses this to
    /// render the "local stub" hint (systemd-resolved on Ubuntu/Fedora).
    pub is_loopback: bool,
}

#[derive(Debug)]
pub enum SystemDnsError {
    /// Reading or parsing the platform's DNS config failed.
    Read(String),
}

impl fmt::Display for SystemDnsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SystemDnsError::Read(msg) => write!(f, "{msg}"),
        }
    }
}

impl Error for SystemDnsError {}

/// Reads the OS's currently configured DNS resolver.
///
/// `Ok(Some(_))` when detection succeeded, `Ok(None)` when the platform is
/// unsupported (Android/iOS) or there are no nameservers configured,
/// `Err(_)` on parse / syscall failure. Synchronous and cheap.
pub fn detect_system_resolver() -> Result<Option<SystemResolver>, SystemDnsError> {
    detect_impl()
}

fn format_address(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => format!("{v4}:53"),
        IpAddr::V6(v6) => format!("[{v6}]:53"),
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
fn detect_impl() -> Result<Option<SystemResolver>, SystemDnsError> {
    let bytes = std::fs::read("/etc/resolv.conf")
        .map_err(|e| SystemDnsError::Read(format!("read /etc/resolv.conf: {e}")))?;
    parse_resolv_conf(&bytes)
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
fn parse_resolv_conf(bytes: &[u8]) -> Result<Option<SystemResolver>, SystemDnsError> {
    let cfg = resolv_conf::Config::parse(bytes)
        .map_err(|e| SystemDnsError::Read(format!("parse /etc/resolv.conf: {e}")))?;

    // Prefer IPv4 since we currently only ship IPv4 sockets on the wire.
    let ip = cfg
        .nameservers
        .iter()
        .find_map(|ns| match ns {
            resolv_conf::ScopedIp::V4(v4) => Some(IpAddr::V4(*v4)),
            _ => None,
        })
        .or_else(|| {
            cfg.nameservers.iter().find_map(|ns| match ns {
                resolv_conf::ScopedIp::V6(v6, _) => Some(IpAddr::V6(*v6)),
                _ => None,
            })
        });

    Ok(ip.map(|ip| SystemResolver {
        address: format_address(ip),
        is_loopback: ip.is_loopback(),
    }))
}

#[cfg(target_os = "windows")]
fn detect_impl() -> Result<Option<SystemResolver>, SystemDnsError> {
    let adapters =
        ipconfig::get_adapters().map_err(|e| SystemDnsError::Read(format!("get_adapters: {e}")))?;
    let ip = adapters
        .iter()
        .filter(|a| a.oper_status() == ipconfig::OperStatus::IfOperStatusUp)
        .flat_map(|a| a.dns_servers().iter().copied())
        .find(|ip| ip.is_ipv4())
        .or_else(|| {
            adapters
                .iter()
                .filter(|a| a.oper_status() == ipconfig::OperStatus::IfOperStatusUp)
                .flat_map(|a| a.dns_servers().iter().copied())
                .next()
        });

    Ok(ip.map(|ip| SystemResolver {
        address: format_address(ip),
        is_loopback: ip.is_loopback(),
    }))
}

#[cfg(target_os = "android")]
impl From<jni::errors::Error> for SystemDnsError {
    fn from(e: jni::errors::Error) -> Self {
        SystemDnsError::Read(format!("jni: {e}"))
    }
}

// Verified manually via APK build; no unit test possible without an emulator.
//
// Every early exit that doesn't produce a resolver returns a descriptive
// `Err`, since the Settings UI (and CLI) only log on `Err` — silent `Ok(None)`
// would leave the user unable to tell why the "Detect system DNS" button
// appeared to do nothing.
#[cfg(target_os = "android")]
fn detect_impl() -> Result<Option<SystemResolver>, SystemDnsError> {
    use jni::objects::{JByteArray, JObject, JValue};
    use jni::{jni_sig, jni_str};

    let ctx = ndk_context::android_context();
    let vm = unsafe { jni::JavaVM::from_raw(ctx.vm().cast()) };

    vm.attach_current_thread(|env| -> Result<Option<SystemResolver>, SystemDnsError> {
        let activity = unsafe { JObject::from_raw(&*env, ctx.context().cast()) };

        let cs_str = env.new_string("connectivity")?;
        let connectivity_manager = env
            .call_method(
                &activity,
                jni_str!("getSystemService"),
                jni_sig!("(Ljava/lang/String;)Ljava/lang/Object;"),
                &[JValue::Object(cs_str.as_ref())],
            )?
            .l()?;
        if connectivity_manager.is_null() {
            return Err(SystemDnsError::Read(
                "android: getSystemService(\"connectivity\") returned null".into(),
            ));
        }

        let network = env
            .call_method(
                &connectivity_manager,
                jni_str!("getActiveNetwork"),
                jni_sig!("()Landroid/net/Network;"),
                &[],
            )?
            .l()?;
        if network.is_null() {
            return Err(SystemDnsError::Read(
                "android: no active network (device offline?)".into(),
            ));
        }

        let link_properties = env
            .call_method(
                &connectivity_manager,
                jni_str!("getLinkProperties"),
                jni_sig!("(Landroid/net/Network;)Landroid/net/LinkProperties;"),
                &[JValue::Object(&network)],
            )?
            .l()?;
        if link_properties.is_null() {
            return Err(SystemDnsError::Read(
                "android: active network has no LinkProperties".into(),
            ));
        }

        let dns_servers = env
            .call_method(
                &link_properties,
                jni_str!("getDnsServers"),
                jni_sig!("()Ljava/util/List;"),
                &[],
            )?
            .l()?;
        if dns_servers.is_null() {
            return Err(SystemDnsError::Read(
                "android: LinkProperties.getDnsServers() returned null".into(),
            ));
        }

        let size = env
            .call_method(&dns_servers, jni_str!("size"), jni_sig!("()I"), &[])?
            .i()?;
        if size == 0 {
            return Err(SystemDnsError::Read(
                "android: active network has zero configured DNS servers".into(),
            ));
        }

        let mut v4: Option<IpAddr> = None;
        let mut v6: Option<IpAddr> = None;
        let mut skipped: u32 = 0;

        for i in 0..size {
            let server = env
                .call_method(
                    &dns_servers,
                    jni_str!("get"),
                    jni_sig!("(I)Ljava/lang/Object;"),
                    &[JValue::Int(i)],
                )?
                .l()?;

            let bytes_obj = env
                .call_method(&server, jni_str!("getAddress"), jni_sig!("()[B"), &[])?
                .l()?;
            let byte_array = unsafe { JByteArray::from_raw(&*env, bytes_obj.as_raw()) };
            let bytes = env.convert_byte_array(&byte_array)?;

            match bytes.len() {
                4 if v4.is_none() => {
                    let mut a = [0u8; 4];
                    a.copy_from_slice(&bytes);
                    v4 = Some(IpAddr::from(a));
                }
                16 if v6.is_none() => {
                    let mut a = [0u8; 16];
                    a.copy_from_slice(&bytes);
                    v6 = Some(IpAddr::from(a));
                }
                _ => {
                    skipped += 1;
                }
            }
        }

        match v4.or(v6) {
            Some(ip) => Ok(Some(SystemResolver {
                address: format_address(ip),
                is_loopback: ip.is_loopback(),
            })),
            None => Err(SystemDnsError::Read(format!(
                "android: {size} DNS server entries returned but none had a usable v4/v6 address ({skipped} skipped)"
            ))),
        }
    })
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "windows",
    target_os = "android"
)))]
fn detect_impl() -> Result<Option<SystemResolver>, SystemDnsError> {
    Ok(None)
}

#[cfg(test)]
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
mod tests {
    use super::*;

    #[test]
    fn typical_ipv4_nameserver() {
        let fixture = b"nameserver 192.168.1.1\nnameserver 8.8.8.8\n";
        let result = parse_resolv_conf(fixture).unwrap().unwrap();
        assert_eq!(result.address, "192.168.1.1:53");
        assert!(!result.is_loopback);
    }

    #[test]
    fn systemd_resolved_stub() {
        let fixture = b"nameserver 127.0.0.53\noptions edns0 trust-ad\n";
        let result = parse_resolv_conf(fixture).unwrap().unwrap();
        assert_eq!(result.address, "127.0.0.53:53");
        assert!(result.is_loopback);
    }

    #[test]
    fn empty_file_returns_none() {
        let fixture = b"";
        assert!(parse_resolv_conf(fixture).unwrap().is_none());
    }

    #[test]
    fn comments_only_returns_none() {
        let fixture = b"# nothing here\n# really\n";
        assert!(parse_resolv_conf(fixture).unwrap().is_none());
    }

    #[test]
    fn ipv6_only_falls_back() {
        let fixture = b"nameserver 2001:4860:4860::8888\n";
        let result = parse_resolv_conf(fixture).unwrap().unwrap();
        assert_eq!(result.address, "[2001:4860:4860::8888]:53");
        assert!(!result.is_loopback);
    }
}
