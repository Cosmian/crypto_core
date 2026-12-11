//! Defines a nonce object, for use in symmetric encryption.
//!
//! A nonce, for Number used ONCE, is a randomly generated number used to
//! ensure a ciphertext cannot be reused, hence avoiding replay attacks.

use crate::{reexport::rand_core::CryptoRng, CryptoBaseError};
use core::fmt::Debug;
use cosmian_crypto_base::{
    bytes_ser_de::{Deserializer, Serializable, Serializer},
    traits::{FixedSizeCBytes, Sampling},
};
use std::ops::Deref;

/// Nonce object of the given size.
///
/// Internally, it uses an array of bytes of the given size.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Nonce<const LENGTH: usize>([u8; LENGTH]);

impl<const LENGTH: usize> Deref for Nonce<LENGTH> {
    type Target = [u8; LENGTH];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<const LENGTH: usize> FixedSizeCBytes<LENGTH> for Nonce<LENGTH> {
    type Error = !;

    fn write(&self, buf: &mut [u8; LENGTH]) -> Result<(), Self::Error> {
        buf.copy_from_slice(&self.0);
        Ok(())
    }

    fn read(buf: &[u8; LENGTH]) -> Result<Self, Self::Error> {
        let mut nonce = [0; LENGTH];
        nonce.copy_from_slice(buf);
        Ok(Self(nonce))
    }
}

impl<const LENGTH: usize> Sampling for Nonce<LENGTH> {
    fn random(rng: &mut impl CryptoRng) -> Self {
        let mut nonce = [0; LENGTH];
        rng.fill_bytes(&mut nonce);
        Self(nonce)
    }
}

impl<const LENGTH: usize> Nonce<LENGTH> {
    #[must_use]
    pub fn xor(&self, b2: &[u8]) -> Self {
        let mut n = self.0;
        for (ni, bi) in n.iter_mut().zip(b2) {
            *ni ^= bi;
        }
        Self(n)
    }
}

impl<const LENGTH: usize> From<[u8; LENGTH]> for Nonce<LENGTH> {
    fn from(b: [u8; LENGTH]) -> Self {
        Self(b)
    }
}

impl<const LENGTH: usize> Serializable for Nonce<LENGTH> {
    type Error = CryptoBaseError;

    fn length(&self) -> usize {
        LENGTH
    }

    fn write(&self, ser: &mut Serializer) -> Result<usize, Self::Error> {
        ser.write_array(&self.0)
    }

    fn read(de: &mut Deserializer) -> Result<Self, Self::Error> {
        de.read_array().map(Self)
    }
}

#[cfg(test)]
mod tests {
    use crate::{symmetric_crypto::nonce::Nonce, traits::Sampling, CsRng};

    const NONCE_LENGTH: usize = 12;

    #[test]
    fn test_nonce() {
        let mut cs_rng = CsRng::from_entropy().unwrap();
        let nonce_1 = Nonce::<NONCE_LENGTH>::random(&mut cs_rng);
        assert_eq!(NONCE_LENGTH, nonce_1.len());
        let nonce_2 = Nonce::<NONCE_LENGTH>::random(&mut cs_rng);
        assert_eq!(NONCE_LENGTH, nonce_2.len());
        assert_ne!(nonce_1, nonce_2);
    }
}
