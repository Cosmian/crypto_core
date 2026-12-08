mod point;
mod scalar;

use cosmian_crypto_base::traits::{CyclicGroup, Name};
pub use point::P256Point;
pub use scalar::P256Scalar;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct P256;

impl Name for P256 {}

impl CyclicGroup for P256 {
    type Element = P256Point;

    type Multiplicity = P256Scalar;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_p256() {
        use cosmian_crypto_base::traits::tests::{test_cyclic_group, test_nike};

        test_cyclic_group::<P256>();
        test_nike::<P256>();
    }
}
