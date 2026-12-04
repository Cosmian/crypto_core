//! This crate implements crypto primitives which are used in many other Cosmian
//! cryptographic crates.

pub use cosmian_crypto_base::{
    bytes_ser_de, traits, traits::Sampling, CsRng, Error as CryptoBaseError, Secret, SymmetricKey,
};
pub use error::CryptoCoreError;

mod error;

mod symmetric_crypto;
pub use symmetric_crypto::*;

#[cfg(feature = "blake")]
pub mod blake2;

#[cfg(feature = "sha3")]
#[macro_use]
pub mod kdf;

pub mod shamir;
pub mod reexport {
    pub use cosmian_crypto_base::reexport::*;
    #[cfg(feature = "sha3")]
    pub use tiny_keccak;
}
