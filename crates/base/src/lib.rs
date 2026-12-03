//! This crate implements crypto primitives which are used in many other Cosmian
//! cryptographic crates.

mod error;
mod key;
mod secret;

pub mod bytes_ser_de;

#[macro_use]
pub mod traits;

#[cfg(feature = "macro")]
#[macro_use]
pub mod bytes;

pub mod reexport {
    pub use rand_core;
    pub use zeroize;
}

use std::ops::{Deref, DerefMut};

pub use error::Error;
use getrandom::SysRng;
pub use key::SymmetricKey;
pub use secret::Secret;

use rand_core::{CryptoRng, SeedableRng};

/// Use `ChaCha` with 12 rounds as cryptographic RNG.
pub struct CsRng(rand_chacha::ChaCha12Rng);

impl SeedableRng for CsRng {
    type Seed = <rand_chacha::ChaCha12Rng as SeedableRng>::Seed;

    fn from_seed(seed: Self::Seed) -> Self {
        Self(rand_chacha::ChaCha12Rng::from_seed(seed))
    }
}

impl CsRng {
    pub fn from_entropy() -> Result<Self, Error> {
        rand_chacha::ChaCha12Rng::try_from_rng(&mut SysRng)
            .map(Self)
            .map_err(|e| Error::System(e.to_string()))
    }
}

impl Deref for CsRng {
    type Target = rand_chacha::ChaCha12Rng;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for CsRng {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

/// Shuffles the given slice in a destructive way.
pub fn shuffle_in_place<X>(xs: &mut [X], rng: &mut impl CryptoRng) {
    for i in 0..xs.len() {
        let j = rng.next_u32() as usize % xs.len();
        xs.swap(i, j);
    }
}

/// Returns a vector containing a shuffled copy of the given elements.
pub fn shuffle<X: Clone>(xs: &[X], rng: &mut impl CryptoRng) -> Vec<X> {
    let mut res = xs.to_vec();
    shuffle_in_place(&mut res, rng);
    res
}
