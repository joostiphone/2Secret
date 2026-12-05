//! The operating system's random number generator for the crates on
//! `rand_core` 0.10 (ssh-key, rsa, p256), which `rand` 0.8's `OsRng` does
//! not serve. It draws from the same source as the rest of 2Secret, so the
//! web vault needs no extra set-up for `getrandom` 0.4.

use rand::RngCore;
use rand_core_010::{Infallible, TryCryptoRng, TryRng};

/// The operating system CSPRNG (`rand::rngs::OsRng`), for `rand_core` 0.10.
/// Like `OsRng` it panics if the operating system cannot give randomness.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct SysRng;

impl TryRng for SysRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok(rand::rngs::OsRng.next_u32())
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        Ok(rand::rngs::OsRng.next_u64())
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        rand::rngs::OsRng.fill_bytes(dst);
        Ok(())
    }
}

impl TryCryptoRng for SysRng {}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core_010::Rng;

    #[test]
    fn gives_random_bytes() {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        SysRng.fill_bytes(&mut a);
        SysRng.fill_bytes(&mut b);
        assert_ne!(a, [0u8; 32]);
        assert_ne!(a, b);
        assert_ne!(SysRng.next_u64(), SysRng.next_u64());
    }
}
