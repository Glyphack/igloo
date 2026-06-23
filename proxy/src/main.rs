use std::collections::HashMap;
use std::env;
use std::io;
use std::net::SocketAddr;
use std::process::exit;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::net::UdpSocket;
use tokio::sync::Mutex;
use tokio::time::{Instant, sleep, timeout};

const MAX_DGRAM: usize = 4096;

#[derive(Clone, Debug)]
struct Args {
    listen: SocketAddr,
    upstream: SocketAddr,
    drop_rate: f64,
    delay_ms: u64,
    delay_jitter_ms: u64,
    upstream_timeout_ms: u64,
    cache: bool,
}

impl Default for Args {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:5353".parse().unwrap(),
            upstream: "1.1.1.1:53".parse().unwrap(),
            drop_rate: 0.5,
            delay_ms: 0,
            delay_jitter_ms: 0,
            upstream_timeout_ms: 15_000,
            cache: true,
        }
    }
}

fn usage() -> ! {
    eprintln!(
        "chaos DNS proxy — forwards UDP DNS queries to an upstream resolver, drops/delays replies for testing.\n\
         \n\
         USAGE:\n  proxy [flags]\n\
         \n\
         FLAGS:\n\
           --listen <addr:port>          default 127.0.0.1:5353\n\
           --upstream <addr:port>        default 1.1.1.1:53\n\
           --drop-rate <0.0..=1.0>       default 0.5\n\
           --delay-ms <u64>              default 0\n\
           --delay-jitter-ms <u64>       default 0\n\
           --upstream-timeout-ms <u64>   default 15000\n\
           --cache <0|1>                 cache upstream responses by QNAME+QTYPE (default 1)\n\
           -h | --help                   show this help"
    );
    exit(2);
}

fn parse_args() -> Args {
    let mut a = Args::default();
    let mut it = env::args().skip(1);
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "-h" | "--help" => usage(),
            "--listen" => {
                a.listen = it
                    .next()
                    .unwrap_or_else(|| usage())
                    .parse()
                    .unwrap_or_else(|_| usage())
            }
            "--upstream" => {
                a.upstream = it
                    .next()
                    .unwrap_or_else(|| usage())
                    .parse()
                    .unwrap_or_else(|_| usage())
            }
            "--drop-rate" => {
                let v: f64 = it
                    .next()
                    .unwrap_or_else(|| usage())
                    .parse()
                    .unwrap_or_else(|_| usage());
                if !(0.0..=1.0).contains(&v) {
                    usage();
                }
                a.drop_rate = v;
            }
            "--delay-ms" => {
                a.delay_ms = it
                    .next()
                    .unwrap_or_else(|| usage())
                    .parse()
                    .unwrap_or_else(|_| usage())
            }
            "--delay-jitter-ms" => {
                a.delay_jitter_ms = it
                    .next()
                    .unwrap_or_else(|| usage())
                    .parse()
                    .unwrap_or_else(|_| usage())
            }
            "--upstream-timeout-ms" => {
                a.upstream_timeout_ms = it
                    .next()
                    .unwrap_or_else(|| usage())
                    .parse()
                    .unwrap_or_else(|_| usage())
            }
            "--cache" => {
                a.cache = match it.next().unwrap_or_else(|| usage()).as_str() {
                    "1" => true,
                    "0" => false,
                    _ => usage(),
                }
            }
            _ => usage(),
        }
    }
    a
}

struct Rng(AtomicU64);

impl Rng {
    fn seed() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0xdead_beef_cafe_f00d);
        let pid = std::process::id() as u64;
        let s = nanos
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .wrapping_add(pid)
            .max(1);
        Self(AtomicU64::new(s))
    }

    fn next_u64(&self) -> u64 {
        // xorshift64 via CAS — non-zero seed stays non-zero forever.
        let mut cur = self.0.load(Ordering::Relaxed);
        loop {
            let mut x = cur;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            match self
                .0
                .compare_exchange_weak(cur, x, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => return x,
                Err(actual) => cur = actual,
            }
        }
    }

    fn gen_bool(&self, p: f64) -> bool {
        let r = (self.next_u64() >> 11) as f64 / ((1u64 << 53) as f64);
        r < p
    }

    fn gen_range_u64(&self, lo: u64, hi_exclusive: u64) -> u64 {
        if hi_exclusive <= lo {
            return lo;
        }
        lo + (self.next_u64() % (hi_exclusive - lo))
    }
}

struct CacheEntry {
    response: Vec<u8>,
    expires_at: Instant,
}

type Cache = Arc<Mutex<HashMap<Vec<u8>, CacheEntry>>>;

// Returns the end offset after a DNS name (label sequence or pointer).
fn skip_name(buf: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let b = *buf.get(pos)?;
        if b == 0 {
            return Some(pos + 1);
        }
        if b & 0xc0 == 0xc0 {
            return Some(pos + 2);
        }
        pos += 1 + (b as usize);
    }
}

// Cache key = raw QNAME bytes + QTYPE[2] + QCLASS[2] from the first question.
fn cache_key(buf: &[u8]) -> Option<Vec<u8>> {
    if buf.len() < 12 {
        return None;
    }
    let qdcount = u16_at(buf, 4)?;
    if qdcount == 0 {
        return None;
    }
    let name_end = skip_name(buf, 12)?;
    if name_end + 4 > buf.len() {
        return None;
    }
    let mut key = buf[12..name_end].to_vec();
    key.extend_from_slice(&buf[name_end..name_end + 4]);
    Some(key)
}

// Returns the minimum TTL across answer records, or None if there are no answers.
fn min_ttl_from_response(buf: &[u8]) -> Option<u32> {
    if buf.len() < 12 {
        return None;
    }
    let qdcount = u16_at(buf, 4)? as usize;
    let ancount = u16_at(buf, 6)? as usize;
    if ancount == 0 {
        return None;
    }
    let mut pos = 12;
    for _ in 0..qdcount {
        pos = skip_name(buf, pos)?;
        pos = pos.checked_add(4)?;
        if pos > buf.len() {
            return None;
        }
    }
    let mut min = u32::MAX;
    for _ in 0..ancount {
        pos = skip_name(buf, pos)?;
        if pos + 10 > buf.len() {
            return None;
        }
        let ttl = u32::from_be_bytes([buf[pos + 4], buf[pos + 5], buf[pos + 6], buf[pos + 7]]);
        min = min.min(ttl);
        let rdlen = u16_at(buf, pos + 8)? as usize;
        pos = pos.checked_add(10 + rdlen)?;
    }
    if min == u32::MAX { None } else { Some(min) }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    let args = parse_args();
    let listen_sock = Arc::new(UdpSocket::bind(args.listen).await?);
    let rng = Arc::new(Rng::seed());
    let cache: Cache = Arc::new(Mutex::new(HashMap::new()));
    eprintln!(
        "[proxy] listening on {} -> upstream {} (drop_rate={:.2}, delay={}+/-{}ms, upstream_timeout={}ms, cache={})",
        args.listen,
        args.upstream,
        args.drop_rate,
        args.delay_ms,
        args.delay_jitter_ms,
        args.upstream_timeout_ms,
        args.cache,
    );

    let mut buf = vec![0u8; MAX_DGRAM];
    loop {
        let (n, client_addr) = listen_sock.recv_from(&mut buf).await?;
        let query = buf[..n].to_vec();
        let sock = listen_sock.clone();
        let rng = rng.clone();
        let args = args.clone();
        let cache = cache.clone();
        tokio::spawn(async move {
            if let Err(e) = handle(query, client_addr, sock, rng, args, cache).await {
                eprintln!("[proxy] {client_addr} handler error: {e}");
            }
        });
    }
}

async fn handle(
    query: Vec<u8>,
    client_addr: SocketAddr,
    listen_sock: Arc<UdpSocket>,
    rng: Arc<Rng>,
    args: Args,
    cache: Cache,
) -> io::Result<()> {
    let qid = u16_at(&query, 0).unwrap_or(0);

    if args.cache {
        if let Some(key) = cache_key(&query) {
            let mut map = cache.lock().await;
            if let Some(entry) = map.get(&key) {
                if entry.expires_at > Instant::now() {
                    let mut resp = entry.response.clone();
                    if resp.len() >= 2 {
                        resp[0] = (qid >> 8) as u8;
                        resp[1] = (qid & 0xff) as u8;
                    }
                    eprintln!("[proxy] {client_addr} cache HIT (qid=0x{qid:04x})");
                    drop(map);
                    listen_sock.send_to(&resp, client_addr).await?;
                    return Ok(());
                } else {
                    map.remove(&key);
                }
            }
        }
    }

    eprintln!(
        "[proxy] {client_addr} -> upstream: {} bytes (qid=0x{:04x})",
        query.len(),
        qid,
    );
    let bind: SocketAddr = if args.upstream.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let up = UdpSocket::bind(bind).await?;
    up.send_to(&query, args.upstream).await?;

    let mut rbuf = vec![0u8; MAX_DGRAM];
    let dur = Duration::from_millis(args.upstream_timeout_ms);
    let (n, _from) = match timeout(dur, up.recv_from(&mut rbuf)).await {
        Ok(Ok(p)) => p,
        Ok(Err(e)) => {
            eprintln!("[proxy] {client_addr} <- upstream: recv error: {e}");
            return Ok(());
        }
        Err(_) => {
            eprintln!(
                "[proxy] {client_addr} <- upstream: upstream did not reply within {}ms — no reply forwarded",
                args.upstream_timeout_ms
            );
            return Ok(());
        }
    };
    let response = &rbuf[..n];

    if args.cache {
        if let Some(key) = cache_key(&query) {
            if let Some(ttl) = min_ttl_from_response(response) {
                if ttl > 0 {
                    let mut stored = response.to_vec();
                    if stored.len() >= 2 {
                        stored[0] = 0;
                        stored[1] = 0;
                    }
                    let expires_at = Instant::now() + Duration::from_secs(u64::from(ttl));
                    cache.lock().await.insert(key, CacheEntry { response: stored, expires_at });
                    eprintln!("[proxy] {client_addr} cached response (ttl={ttl}s)");
                }
            }
        }
    }

    if rng.gen_bool(args.drop_rate) {
        eprintln!(
            "[proxy] {client_addr} <- upstream: {n} bytes  DROPPED (drop_rate={:.2})",
            args.drop_rate
        );
        return Ok(());
    }

    let total_delay = args
        .delay_ms
        .saturating_add(rng.gen_range_u64(0, args.delay_jitter_ms.saturating_add(1)));
    if total_delay > 0 {
        eprintln!("[proxy] {client_addr} <- upstream: {n} bytes  delay {total_delay}ms then forward");
        sleep(Duration::from_millis(total_delay)).await;
    } else {
        eprintln!("[proxy] {client_addr} <- upstream: {n} bytes  forward");
    }

    listen_sock.send_to(response, client_addr).await?;
    Ok(())
}

fn u16_at(buf: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*buf.get(i)?, *buf.get(i + 1)?]))
}
