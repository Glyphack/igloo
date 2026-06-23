pub mod base36;
pub mod last_seen;
pub mod req_res;

pub const NOISE_PATTERN: &str = "Noise_NK_25519_ChaChaPoly_BLAKE2s";
pub const NOISE_PROLOGUE: &[u8] = b"mashti hasti";
pub const NOISE_MAX_MSG_LEN: usize = 65535;

// DNS wire-format limits.
pub const MAX_LABEL_LEN: usize = 63;
pub const MAX_UDP_MSG: usize = 512;
pub const MAX_QNAME_OCTETS: usize = 255;
pub const MAX_REQUEST_LEN: usize = 4 * MAX_LABEL_LEN;

pub type UserId = usize;
pub type UserName = String;
pub type MediaId = u64;

const SERVER_PUBKEYS_FILE: &str = include_str!("../keys.pub");

pub fn server_pubkeys() -> Vec<[u8; 32]> {
    SERVER_PUBKEYS_FILE
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(|s| {
            let bytes = base36::base36_decode(s).expect("invalid base36 in keys.pub");
            bytes
                .try_into()
                .expect("server public key must be 32 bytes")
        })
        .collect()
}
