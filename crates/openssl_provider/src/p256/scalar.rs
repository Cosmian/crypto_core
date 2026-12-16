use crate::{p256::NID, FFIMonad};
use cosmian_crypto_base::{
    bytes_ser_de::{Deserializer, Serializable, Serializer},
    implement_abelian_group, implement_commutative_ring, implement_monoid_arithmetic,
    reexport::{
        rand_core::CryptoRng,
        zeroize::{Zeroize, ZeroizeOnDrop},
    },
    traits::{AbelianGroup, Field, FixedSizeCBytes, Group, Monoid, Ring, Sampling, Seedable, Zero},
    Error, Secret,
};
use openssl::{
    bn::{BigNum, BigNumContext},
    ec::EcGroup,
    error::ErrorStack,
};
use std::ops::Div;

fn clone_big_num(n: &BigNum) -> Result<BigNum, ErrorStack> {
    let mut bytes = n.to_vec();
    let clone = BigNum::from_slice(&bytes);
    bytes.zeroize();
    clone
}

fn get_group_order(ctxt: &mut BigNumContext) -> Result<BigNum, ErrorStack> {
    let mut order = BigNum::new()?;
    let group = EcGroup::from_curve_name(NID)?;
    group.order(&mut order, ctxt)?;
    Ok(order)
}

/// Interprets `bytes` as a big-endian integer and reduces it modulo the group order.
fn reduce_mod_order(bytes: &[u8]) -> Result<BigNum, ErrorStack> {
    let n = BigNum::from_slice(bytes)?;
    let mut ctxt = BigNumContext::new()?;
    let mut res = BigNum::new()?;
    let order = get_group_order(&mut ctxt)?;
    res.nnmod(&n, &order, &mut ctxt)?;
    Ok(res)
}

#[derive(Debug)]
pub struct P256Scalar(pub(crate) Result<BigNum, ErrorStack>);

impl FFIMonad for P256Scalar {
    type Error = ErrorStack;

    fn is_ok(&self) -> bool {
        self.0.is_ok()
    }

    fn manage_error<E: std::error::Error>(self, f: fn(Self::Error) -> E) -> Result<Self, E> {
        self.0.map(Ok).map(Self).map_err(f)
    }
}

impl ZeroizeOnDrop for P256Scalar {}

impl Clone for P256Scalar {
    fn clone(&self) -> Self {
        match &self.0 {
            Ok(n) => Self(clone_big_num(n)),
            Err(e) => Self(Err(e.clone())),
        }
    }
}

impl PartialEq for P256Scalar {
    fn eq(&self, other: &Self) -> bool {
        match (&self.0, &other.0) {
            (Ok(lhs), Ok(rhs)) => lhs == rhs,
            // OpenSSL bindings do not implement the correct equality traits for
            // the error type and it seems hard to fix it here. Considering that
            // two scalars in an error state are not equal seems okay to work
            // with, but it leaks implementation details...
            (Err(_), Err(_)) | (Ok(_), Err(_)) | (Err(_), Ok(_)) => false,
        }
    }
}

impl Eq for P256Scalar {}

impl P256Scalar {
    pub const LENGTH: usize = 32;
}

impl Seedable<{ Self::LENGTH }> for P256Scalar {
    fn from_seed(seed: &Secret<{ Self::LENGTH }>) -> Self {
        Self(reduce_mod_order(&**seed))
    }
}

impl Sampling for P256Scalar {
    /// Draws 48 bytes (the group order size plus 128 bits, so that the modular
    /// reduction bias is below 2^-128) from `rng` and reduces them modulo the
    /// group order. The result is a deterministic function of the RNG stream.
    fn random(rng: &mut impl CryptoRng) -> Self {
        let mut bytes = [0_u8; 48];
        rng.fill_bytes(&mut bytes);
        let scalar = reduce_mod_order(&bytes);
        bytes.zeroize();
        Self(scalar)
    }
}

impl Monoid for P256Scalar {
    fn id() -> Self {
        Self(BigNum::from_u32(0))
    }

    fn op(&self, rhs: &Self) -> Self {
        let op = |lhs: &BigNum, rhs: &BigNum| {
            let mut ctxt = BigNumContext::new()?;
            let mut res = BigNum::new()?;
            let order = get_group_order(&mut ctxt)?;
            res.mod_add(lhs, rhs, &order, &mut ctxt)?;
            Ok(res)
        };
        match (&self.0, &rhs.0) {
            (Ok(lhs), Ok(rhs)) => Self(op(lhs, rhs)),
            (Ok(_), Err(e)) => Self(Err(e.clone())),
            (Err(e), Ok(_)) => Self(Err(e.clone())),
            (Err(lhs), Err(rhs)) => {
                // Merges errors into a single stack.
                lhs.put();
                rhs.put();
                Self(Err(ErrorStack::get()))
            }
        }
    }
}

implement_monoid_arithmetic!(P256Scalar);

impl Group for P256Scalar {
    fn invert(&self) -> Self {
        let invert = |n: &BigNum| {
            let mut res = clone_big_num(n)?;
            res.set_negative(true);
            Ok(res)
        };
        match &self.0 {
            Ok(n) => Self(invert(n)),
            Err(e) => Self(Err(e.clone())),
        }
    }
}

implement_abelian_group!(P256Scalar);

impl Ring for P256Scalar {
    fn id() -> Self {
        Self(BigNum::from_u32(1))
    }

    fn op(&self, rhs: &Self) -> Self {
        let op = |lhs: &BigNum, rhs: &BigNum| {
            let mut ctxt = BigNumContext::new()?;
            let mut res = BigNum::new()?;
            let order = get_group_order(&mut ctxt)?;
            res.mod_mul(lhs, rhs, &order, &mut ctxt)?;
            Ok(res)
        };
        match (&self.0, &rhs.0) {
            (Ok(lhs), Ok(rhs)) => Self(op(lhs, rhs)),
            (Ok(_), Err(e)) => Self(Err(e.clone())),
            (Err(e), Ok(_)) => Self(Err(e.clone())),
            (Err(lhs), Err(rhs)) => {
                // Merges errors into a single stack.
                lhs.put();
                rhs.put();
                Self(Err(ErrorStack::get()))
            }
        }
    }
}

implement_commutative_ring!(P256Scalar);

impl Field for P256Scalar {
    type InvError = Error;

    fn invert(&self) -> Result<Self, Self::InvError> {
        let invert = |n: &BigNum| {
            let mut ctxt = BigNumContext::new()?;
            let mut res = BigNum::new()?;
            let order = get_group_order(&mut ctxt)?;
            res.mod_inverse(n, &order, &mut ctxt)?;
            Ok(res)
        };
        match &self.0 {
            Ok(n) => {
                if self.is_zero() {
                    return Err(Error::InversionError(
                        "monoid identity scalar has no inverse".to_string(),
                    ));
                }
                invert(n).map(|n| Self(Ok(n))).map_err(|e: ErrorStack| {
                    Error::InversionError(format!("error occurred upon inverting the scalar: {e}"))
                })
            }
            Err(e) => Err(Error::InversionError(format!(
                "cannot invert a scalar in error state: {e}"
            ))),
        }
    }
}

impl Div for P256Scalar {
    type Output = Result<Self, Error>;

    fn div(self, rhs: Self) -> Self::Output {
        <P256Scalar as Field>::invert(&rhs).map(|rhs| self * rhs)
    }
}

impl Div<&P256Scalar> for P256Scalar {
    type Output = Result<Self, Error>;

    fn div(self, rhs: &Self) -> Self::Output {
        <P256Scalar as Field>::invert(rhs).map(|rhs| self * rhs)
    }
}

impl Div<&P256Scalar> for &P256Scalar {
    type Output = Result<P256Scalar, Error>;

    fn div(self, rhs: &P256Scalar) -> Self::Output {
        <P256Scalar as Field>::invert(rhs).map(|rhs| self * &rhs)
    }
}

impl FixedSizeCBytes<{ P256Scalar::LENGTH }> for P256Scalar {
    const LENGTH: usize = Self::LENGTH;

    type Error = Error;

    fn write(&self, buf: &mut [u8; P256Scalar::LENGTH]) -> Result<(), Self::Error> {
        match &self.0 {
            Ok(n) => {
                let mut bytes = n
                    .to_vec_padded(Self::LENGTH as i32)
                    .map_err(|e| Error::GenericSerializationError(e.to_string()))?;
                buf.copy_from_slice(&bytes);
                bytes.zeroize();
                Ok(())
            }
            Err(e) => Err(Error::GenericSerializationError(e.to_string())),
        }
    }

    fn read(buf: &[u8; P256Scalar::LENGTH]) -> Result<Self, Self::Error> {
        BigNum::from_slice(buf).map(Ok).map(Self).map_err(|e| {
            Error::GenericDeserializationError(format!("cannot deserialize scalar: {e}"))
        })
    }
}

impl Serializable for P256Scalar {
    type Error = Error;

    fn length(&self) -> usize {
        Self::LENGTH
    }

    fn write(&self, ser: &mut Serializer) -> Result<usize, Self::Error> {
        match &self.0 {
            Ok(n) => {
                let mut bytes = n.to_vec_padded(Self::LENGTH as i32).map_err(|e| {
                    Error::GenericSerializationError(format!(
                        "failed to serialize P256 scalar with {e}"
                    ))
                })?;
                let n = ser.write_array(&bytes);
                bytes.zeroize();
                n
            }
            Err(e) => Err(Error::GenericSerializationError(format!(
                "cannot serialize a scalar in error state: {e}"
            ))),
        }
    }

    fn read(de: &mut Deserializer) -> Result<Self, Self::Error> {
        let mut bytes = de.read_array::<{ Self::LENGTH }>()?;
        let res = <Self as FixedSizeCBytes<{ Self::LENGTH }>>::read(&bytes);
        bytes.zeroize();
        res
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cosmian_crypto_base::{
        bytes_ser_de::test_serialization, reexport::rand_core::SeedableRng,
        traits::tests::test_field, CsRng,
    };

    #[test]
    fn test_p256_scalar() {
        test_field::<P256Scalar>();

        // Test serialization.
        let mut rng = CsRng::from_entropy().unwrap();
        let s = P256Scalar::random(&mut rng);
        test_serialization(&s).unwrap();

        // Test serialization from seed.
        let mut rng = CsRng::from_entropy().unwrap();
        let seed = Secret::<{ P256Scalar::LENGTH }>::random(&mut rng);
        let s = P256Scalar::from_seed(&seed);
        test_serialization(&s).unwrap();
    }

    #[test]
    fn test_p256_scalar_random_honours_rng() {
        let sample = |seed: u8| P256Scalar::random(&mut CsRng::from_seed([seed; 32]));
        assert_eq!(sample(1), sample(1));
        assert_ne!(sample(1), sample(2));
    }
}
