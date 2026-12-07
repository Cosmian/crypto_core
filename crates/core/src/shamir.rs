use crate::CryptoCoreError;
use cosmian_crypto_base::{
    bytes_ser_de::{Deserializer, Serializable, Serializer},
    reexport::{rand_core::CryptoRng, zeroize::ZeroizeOnDrop},
    traits::{symmetric::HASH, Field, One, Sampling, Zero},
    Secret,
};
use std::{
    collections::BTreeMap,
    marker::PhantomData,
    num::NonZeroUsize,
    ops::{Add, Div, Mul, Neg, Sub},
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShamirShare<Scalar> {
    /// Shamir index start at one (since the evaluation in zero is the secret).
    index: NonZeroUsize,

    /// Minimum number of shares needed to reconstruct the secret.
    thres: NonZeroUsize,

    /// Actual value of the share.
    e_i: Scalar,
}

impl<Scalar> ShamirShare<Scalar> {
    pub fn index(&self) -> NonZeroUsize {
        self.index
    }

    pub fn threshold(&self) -> NonZeroUsize {
        self.thres
    }
}

impl<Scalar: Serializable> Serializable for ShamirShare<Scalar> {
    type Error = CryptoCoreError;

    fn length(&self) -> usize {
        self.index.length() + self.thres.length() + self.e_i.length()
    }

    fn write(&self, ser: &mut Serializer) -> Result<usize, Self::Error> {
        Ok(ser.write(&self.index)?
            + ser.write(&self.thres)?
            + ser
                .write(&self.e_i)
                .map_err(|e| CryptoCoreError::GenericSerializationError(e.to_string()))?)
    }

    fn read(de: &mut Deserializer) -> Result<Self, Self::Error> {
        Ok(Self {
            index: de.read()?,
            thres: de.read()?,
            e_i: de.read().map_err(|e: Scalar::Error| {
                CryptoCoreError::GenericDeserializationError(e.to_string())
            })?,
        })
    }
}

/// This type is a module that implements Shamir secret sharing based on an
/// abstract scalar type which serialized byte size is given at compile time.
pub struct ShamirSecretSharing<const SIZE: usize, Scalar: Field, Hash: HASH<SIZE>>(
    PhantomData<(Scalar, Hash)>,
)
where
    for<'a> &'a Scalar: Neg<Output = Scalar>,
    for<'a, 'b> &'a Scalar: Add<&'b Scalar, Output = Scalar>,
    for<'a, 'b> &'a Scalar: Sub<&'b Scalar, Output = Scalar>,
    for<'a, 'b> &'a Scalar: Mul<&'b Scalar, Output = Scalar>,
    for<'a, 'b> &'a Scalar: Div<&'b Scalar, Output = Result<Scalar, Scalar::InvError>>;

impl<
        const SIZE: usize,
        Scalar: ZeroizeOnDrop + Sampling + Field + Serializable,
        Hash: HASH<SIZE>,
    > ShamirSecretSharing<SIZE, Scalar, Hash>
where
    for<'a> &'a Scalar: Neg<Output = Scalar>,
    for<'a, 'b> &'a Scalar: Add<&'b Scalar, Output = Scalar>,
    for<'a, 'b> &'a Scalar: Sub<&'b Scalar, Output = Scalar>,
    for<'a, 'b> &'a Scalar: Mul<&'b Scalar, Output = Scalar>,
    for<'a, 'b> &'a Scalar: Div<&'b Scalar, Output = Result<Scalar, <Scalar as Field>::InvError>>,
{
    /// Return the hash the scalar to guarantee uniform output over the whole
    /// byte range.
    fn scalar_to_secret(s: &Scalar) -> Result<Secret<SIZE>, CryptoCoreError> {
        let bytes = s
            .serialize()
            .map_err(|e| CryptoCoreError::GenericSerializationError(e.to_string()))?;
        let mut res = Secret::<SIZE>::new();
        Hash::hash(vec![&*bytes], &mut res)
            .map_err(|e| CryptoCoreError::Shamir(format!("failed hashing bytes to seed: {e}")))?;
        Ok(res)
    }

    fn ith_scalar(i: usize) -> Scalar {
        (0..i).fold(<Scalar as Zero>::zero(), |s, _| s + <Scalar as One>::one())
    }

    /// Evaluates the polynomial defined by the given coefficients (constant
    /// term first) at the given scalar using the Horner's method.
    fn poly_eval(coeffs: &[Scalar], x: &Scalar) -> Scalar {
        coeffs
            .iter()
            .rev()
            .fold(<Scalar as Zero>::zero(), |acc, c| acc * x + c)
    }

    /// Splits a freshly generated `Secret` into `count` shares, such that any
    /// combination of `thres` such shares can reconstruct it.
    pub fn split(
        rng: &mut impl CryptoRng,
        thres: NonZeroUsize,
        count: NonZeroUsize,
    ) -> Result<(Secret<SIZE>, Vec<ShamirShare<Scalar>>), CryptoCoreError> {
        // A threshold equal to one makes no sense since it enables any party to
        // reconstruct the shared secret, while a threshold greater than the
        // number of parties makes no sense since it prevents any coalition of
        // parties from reconstructing the shared secret.
        if !(NonZeroUsize::MIN < thres && thres <= count) {
            return Err(CryptoCoreError::Shamir(format!(
                "The threshold {thres} must be greater than one, \
                 but less than or equal to the total number of parties {count}."
            )));
        }

        let coeffs = {
            // For Shamir secret sharing, the number of shares required to
            // reconstruct the secret is degree + 1.
            let degree = thres.get() - 1;
            (0..=degree)
                .map(|_| Scalar::random(&mut *rng))
                .collect::<Vec<_>>()
        };

        let secret = Self::scalar_to_secret(
            coeffs
                .first()
                .expect("(1 < threshold) && (threshold = degree + 1) => 0 < degree"),
        )?;

        let shares =
            (1..=count.get()).try_fold(Vec::with_capacity(count.get()), |mut acc, index| {
                let share = ShamirShare {
                    index: NonZeroUsize::new(index).expect("1 <= index <= count"),
                    thres,
                    e_i: Self::poly_eval(&coeffs, &Self::ith_scalar(index)),
                };
                acc.push(share);
                Ok::<_, CryptoCoreError>(acc)
            })?;

        Ok((secret, shares))
    }

    /// Evaluates the Lagrange basis polynomial at zero for the given share
    /// index in the context of the given shares.
    ///
    /// The computation ignores all shares which index is equal to the given one
    /// in order to guarantee a successful computation, which implies that
    /// incorrect or malicious inputs (e.g. which index has been forged) quietly
    /// get an incorrect result.
    fn lagrange_eval(index: &NonZeroUsize, shares: &[&ShamirShare<Scalar>]) -> Scalar {
        let (num, den) = {
            let xi = Self::ith_scalar(index.get());
            shares.iter().fold(
                (<Scalar as One>::one(), <Scalar as One>::one()),
                |(num, den), share_j| {
                    // Ignore all shares with the same index as they lead to a
                    // null denominator which cannot be inverted.
                    if &share_j.index == index {
                        (num, den)
                    } else {
                        let xj = Self::ith_scalar(share_j.index.get());
                        (num * (-&xj), den * (&xi - &xj))
                    }
                },
            )
        };

        num * <Scalar as Field>::invert(&den)
            .expect("the index equality test guarantees the denominator is not null")
    }

    /// Reconstructs the shared secret from a the given shares.
    ///
    /// At least `threshold` shares are required to reconstruct the secret. In
    /// case more shares were given, the first `threshold` ones are used and the
    /// rest is ignored.
    ///
    /// Malicious inputs are not guarded against, but return a random value.
    pub fn merge(
        shares: &BTreeMap<NonZeroUsize, ShamirShare<Scalar>>,
    ) -> Result<Secret<SIZE>, CryptoCoreError> {
        let Some(first) = shares.values().next() else {
            return Err(CryptoCoreError::Shamir("no share were given".to_owned()));
        };

        let shares = shares.values().take(first.thres.get()).collect::<Vec<_>>();

        if shares.len() < first.thres.get() {
            return Err(CryptoCoreError::Shamir(format!(
                "at least {} shares are required to reconstruct the secret, \
                 but {} were given",
                first.thres.get(),
                shares.len()
            )));
        }

        let acc = shares.iter().fold(<Scalar as Zero>::zero(), |acc, share| {
            acc + &share.e_i * &Self::lagrange_eval(&share.index, &shares)
        });

        Self::scalar_to_secret(&acc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shamir::{ShamirSecretSharing, ShamirShare};
    use cosmian_crypto_base::{
        bytes_ser_de::test_serialization,
        shuffle_in_place,
        traits::{Field, Sampling},
        CsRng,
    };
    use cosmian_openssl_provider::{hash::Sha3_256, p256::P256Scalar};
    use cosmian_rust_curve25519_provider::R25519Scalar;
    use std::{collections::BTreeMap, fmt::Debug, num::NonZeroUsize};

    #[test]
    fn test_openssl_sss() {
        test_shamir_secret_sharing::<{ Sha3_256::LENGTH }, P256Scalar, Sha3_256>()
    }

    #[test]
    fn test_dalek_sss() {
        test_shamir_secret_sharing::<{ Sha3_256::LENGTH }, R25519Scalar, Sha3_256>()
    }

    fn test_shamir_secret_sharing<
        const SIZE: usize,
        Scalar: Clone + Debug + ZeroizeOnDrop + Sampling + Field + Serializable,
        Hash: HASH<SIZE>,
    >()
    where
        for<'a> &'a Scalar: Neg<Output = Scalar>,
        for<'a, 'b> &'a Scalar: Add<&'b Scalar, Output = Scalar>,
        for<'a, 'b> &'a Scalar: Sub<&'b Scalar, Output = Scalar>,
        for<'a, 'b> &'a Scalar: Mul<&'b Scalar, Output = Scalar>,
        for<'a, 'b> &'a Scalar: Div<&'b Scalar, Output = Result<Scalar, Scalar::InvError>>,
    {
        const THRES: usize = 3;
        const COUNT: usize = 5;

        let mut rng = CsRng::from_entropy().unwrap();
        let (secret, shares) = ShamirSecretSharing::<SIZE, Scalar, Hash>::split(
            &mut rng,
            NonZeroUsize::try_from(THRES).unwrap(),
            NonZeroUsize::try_from(COUNT).unwrap(),
        )
        .unwrap();

        assert_eq!(COUNT, shares.len());

        test_serialization(&shares[0]).unwrap();

        {
            // Reconstruction from all the shares is possible.
            let shares = shares
                .iter()
                .cloned()
                .map(|share| (share.index, share))
                .collect::<BTreeMap<NonZeroUsize, ShamirShare<Scalar>>>();

            let reconstructed_secret =
                ShamirSecretSharing::<SIZE, Scalar, Hash>::merge(&shares).unwrap();

            assert_eq!(secret, reconstructed_secret);
        }

        {
            // Reconstruction from `threshold` shares is possible.
            let shares = shares
                .iter()
                .take(THRES)
                .cloned()
                .map(|share| (share.index, share))
                .collect::<BTreeMap<NonZeroUsize, ShamirShare<Scalar>>>();

            let reconstructed_secret =
                ShamirSecretSharing::<SIZE, Scalar, Hash>::merge(&shares).unwrap();

            assert_eq!(secret, reconstructed_secret);
        }

        {
            // Reconstruction from `threshold - 1` shares is impossible.
            let shares = shares
                .iter()
                .take(THRES - 1)
                .cloned()
                .map(|share| (share.index, share))
                .collect::<BTreeMap<NonZeroUsize, ShamirShare<Scalar>>>();

            assert!(ShamirSecretSharing::<SIZE, Scalar, Hash>::merge(&shares).is_err());
        }

        {
            let (_, new_shares) = ShamirSecretSharing::<SIZE, Scalar, Hash>::split(
                &mut rng,
                NonZeroUsize::try_from(THRES).unwrap(),
                NonZeroUsize::try_from(COUNT).unwrap(),
            )
            .unwrap();

            // Mix shares, making sure there isn't enough shares from a single
            // split to allow reconstructing the secret.
            let mut shares = shares
                .iter()
                .take(THRES - 1)
                .cloned()
                .chain(new_shares.iter().rev().take(THRES - 1).cloned())
                .collect::<Vec<_>>();

            // Shuffle for good measure.
            shuffle_in_place(&mut shares, &mut rng);

            // Reconstruction from a mix of shares from different splits is
            // impossible.
            let shares = shares
                .into_iter()
                .map(|share| (share.index, share))
                .collect::<BTreeMap<NonZeroUsize, ShamirShare<Scalar>>>();

            let reconstructed_secret =
                ShamirSecretSharing::<SIZE, Scalar, Hash>::merge(&shares).unwrap();

            assert_ne!(secret, reconstructed_secret);
        }

        {
            // A threshold equal to the number of shares is valid.
            let (new_secret, new_shares) = ShamirSecretSharing::<SIZE, Scalar, Hash>::split(
                &mut rng,
                NonZeroUsize::try_from(COUNT).unwrap(),
                NonZeroUsize::try_from(COUNT).unwrap(),
            )
            .unwrap();

            assert_eq!(COUNT, new_shares.len());

            {
                // Reconstruction from all the shares is possible.
                let shares = new_shares
                    .iter()
                    .cloned()
                    .map(|share| (share.index, share))
                    .collect::<BTreeMap<NonZeroUsize, ShamirShare<Scalar>>>();

                let reconstructed_secret =
                    ShamirSecretSharing::<SIZE, Scalar, Hash>::merge(&shares).unwrap();

                assert_eq!(new_secret, reconstructed_secret);
            }

            {
                // Reconstruction from `count - 1` shares is impossible.
                let shares = new_shares
                    .iter()
                    .take(COUNT - 1)
                    .cloned()
                    .map(|share| (share.index, share))
                    .collect::<BTreeMap<NonZeroUsize, ShamirShare<Scalar>>>();

                assert!(ShamirSecretSharing::<SIZE, Scalar, Hash>::merge(&shares).is_err());
            }
        }

        {
            // A threshold greater than the number of shares is invalid.
            let res = ShamirSecretSharing::<SIZE, Scalar, Hash>::split(
                &mut rng,
                NonZeroUsize::try_from(COUNT + 1).unwrap(),
                NonZeroUsize::try_from(COUNT).unwrap(),
            );

            assert!(res.is_err());
        }
    }
}
