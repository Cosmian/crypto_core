use crate::error::Error;
use cosmian_crypto_base::{
    impl_authentication_scheme_for_hash,
    reexport::zeroize::Zeroize,
    traits::{
        symmetric::{HASH, XOF},
        Name,
    },
};
use openssl::hash::{Hasher, MessageDigest};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sha256;

impl Name for Sha256 {}

impl HASH<32> for Sha256 {
    type State = Hasher;

    type Error = Error;

    fn initialize() -> Result<Self::State, Self::Error> {
        Hasher::new(MessageDigest::sha256()).map_err(Error::from)
    }

    fn update(state: &mut Self::State, bytes: &[u8]) -> Result<(), Self::Error> {
        state.update(bytes).map_err(Error::from)
    }

    fn finalize(mut state: Self::State, buffer: &mut [u8; 32]) -> Result<(), Self::Error> {
        let mut bytes = state.finish()?;
        buffer.copy_from_slice(&bytes);
        // Zeroize the bytes in case they are used as a secret.
        bytes.zeroize();
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sha3_256;

impl Name for Sha3_256 {}

impl HASH<32> for Sha3_256 {
    type State = Hasher;

    type Error = Error;

    fn initialize() -> Result<Self::State, Self::Error> {
        Hasher::new(MessageDigest::sha3_256()).map_err(Error::from)
    }

    fn update(state: &mut Self::State, bytes: &[u8]) -> Result<(), Self::Error> {
        state.update(bytes).map_err(Error::from)
    }

    fn finalize(mut state: Self::State, buffer: &mut [u8; 32]) -> Result<(), Self::Error> {
        let mut bytes = state.finish()?;
        buffer.copy_from_slice(&bytes);
        // Zeroize the bytes in case they are used as a secret.
        bytes.zeroize();
        Ok(())
    }
}

impl_authentication_scheme_for_hash!(Sha3_256);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shake256;

impl Name for Shake256 {}

impl XOF for Shake256 {
    type State = Hasher;

    type Error = Error;

    fn initialize() -> Result<Self::State, Self::Error> {
        Hasher::new(MessageDigest::shake_256()).map_err(Error::from)
    }

    fn update(state: &mut Self::State, bytes: &[u8]) -> Result<(), Self::Error> {
        state.update(bytes).map_err(Error::from)
    }

    fn finalize(mut state: Self::State, buffer: &mut [u8]) -> Result<(), Self::Error> {
        state.finish_xof(buffer).map_err(Error::from)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cosmian_crypto_base::{
        traits::tests::{test_hash, test_seal, test_xof},
        Error,
    };

    #[test]
    fn test_hash_algorithms() {
        test_hash::<{ Sha256::LENGTH }, Sha256>();
        test_hash::<{ Sha3_256::LENGTH }, Sha3_256>();
        test_xof::<Shake256>();
    }

    #[test]
    fn test_sha3_seal() {
        let msg = "my secret message".to_string();
        test_seal::<Sha3_256, String, Error>(&msg);
    }
}
