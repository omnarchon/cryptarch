use chacha20::ChaCha20Rng;
use cryptarch::IdentityKeyPair;
use rand_core::SeedableRng;
fn main() {
    let mut r = ChaCha20Rng::from_seed([77; 32]);
    let id = IdentityKeyPair::generate(&mut r);
    std::fs::write(std::env::args().nth(1).unwrap(), id.public().to_bytes()).unwrap();
}
