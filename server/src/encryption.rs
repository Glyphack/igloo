use shared::NOISE_PATTERN;
use snow::Builder;

/// Static key that verifies server identity
pub fn generate_static_keypair() -> Result<snow::Keypair, snow::Error> {
    let params: snow::params::NoiseParams = NOISE_PATTERN.parse().unwrap();
    Builder::new(params).generate_keypair()
}
