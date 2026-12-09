use zeroize::Zeroizing;

use crate::{
    bytes_ser_de::Serializable,
    reexport::{rand_core::CryptoRng, zeroize::ZeroizeOnDrop},
    traits::{AuthenticationScheme, CyclicGroup, Field, Name, One, Sampling, Seedable},
    Error, Secret, SymmetricKey,
};
use std::ops::{Add, Div, Mul, Neg, Sub};

pub mod cyclic_group_to_kem;
pub mod kem_combiner;
pub mod kem_to_pke;

/// Non-Interactive Key Exchange.
pub trait NIKE {
    type SecretKey: Serializable + ZeroizeOnDrop;
    type PublicKey: Serializable + for<'z> From<&'z Self::SecretKey>;

    /// The shared secret is not always a symmetric key, as such it is not
    /// required to be uniformly-random over its domain and is not always
    /// suitable to use as a symmetric key. However, provided it contains enough
    /// entropy, it is suitable to use as a KDF seed.
    type SharedSecret: ZeroizeOnDrop;

    type Error: std::error::Error;

    /// Generates a new random keypair.
    fn keygen(rng: &mut impl CryptoRng) -> Result<(Self::SecretKey, Self::PublicKey), Self::Error>;

    /// Generates the shared secret associated to the given keypair.
    fn shared_secret(
        sk: &Self::SecretKey,
        pk: &Self::PublicKey,
    ) -> Result<Self::SharedSecret, Self::Error>;
}

// A cyclic group trivially implements a NIKE.
impl<T: CyclicGroup> NIKE for T
where
    T::Element: ZeroizeOnDrop + Serializable,
    T::Multiplicity: Sampling + ZeroizeOnDrop + Serializable,
    for<'a> &'a T::Element: Neg<Output = T::Element>,
    for<'a, 'b> &'a T::Element: Add<&'b T::Element, Output = T::Element>,
    for<'a, 'b> &'a T::Element: Sub<&'b T::Element, Output = T::Element>,
    for<'a, 'b> &'a T::Element: Mul<T::Multiplicity, Output = T::Element>,
    for<'a, 'b> &'a T::Element: Mul<&'b T::Multiplicity, Output = T::Element>,
    for<'a> &'a T::Multiplicity: Neg<Output = T::Multiplicity>,
    for<'a, 'b> &'a T::Multiplicity: Add<&'b T::Multiplicity, Output = T::Multiplicity>,
    for<'a, 'b> &'a T::Multiplicity: Sub<&'b T::Multiplicity, Output = T::Multiplicity>,
    for<'a, 'b> &'a T::Multiplicity: Mul<&'b T::Multiplicity, Output = T::Multiplicity>,
    for<'a, 'b> &'a T::Multiplicity: Div<
        &'b T::Multiplicity,
        Output = Result<T::Multiplicity, <T::Multiplicity as Field>::InvError>,
    >,
{
    type SecretKey = T::Multiplicity;

    type PublicKey = T::Element;

    type SharedSecret = T::Element;

    type Error = Error;

    fn keygen(rng: &mut impl CryptoRng) -> Result<(Self::SecretKey, Self::PublicKey), Self::Error> {
        let sk = T::Multiplicity::random(rng);
        let pk = T::Element::one() * &sk;
        Ok((sk, pk))
    }

    fn shared_secret(
        sk: &Self::SecretKey,
        pk: &Self::PublicKey,
    ) -> Result<Self::SharedSecret, Self::Error> {
        Ok(pk * sk)
    }
}

pub trait SeedableNIKE<const SEED_LENGTH: usize>: NIKE {
    const SEED_LENGTH: usize = SEED_LENGTH;

    fn keygen_from_seed(
        seed: &Secret<SEED_LENGTH>,
    ) -> Result<(Self::SecretKey, Self::PublicKey), Self::Error>;
}

impl<const SEED_LENGTH: usize, T: NIKE> SeedableNIKE<SEED_LENGTH> for T
where
    T::SecretKey: Seedable<SEED_LENGTH>,
{
    fn keygen_from_seed(
        seed: &Secret<SEED_LENGTH>,
    ) -> Result<(Self::SecretKey, Self::PublicKey), Self::Error> {
        let sk = T::SecretKey::from_seed(seed);
        let pk = T::PublicKey::from(&sk);
        Ok((sk, pk))
    }
}

/// Non-Interactive Key Exchange which public keys for a cyclic group.
pub trait KeyHomomorphicNike:
    CyclicGroup
    + NIKE<SecretKey = Self::Multiplicity, PublicKey = Self::Element, SharedSecret = Self::Element>
where
    for<'a> &'a Self::PublicKey: Neg<Output = Self::PublicKey>,
    for<'a, 'b> &'a Self::PublicKey: Add<&'b Self::PublicKey, Output = Self::PublicKey>,
    for<'a, 'b> &'a Self::PublicKey: Sub<&'b Self::PublicKey, Output = Self::PublicKey>,
    for<'a, 'b> &'a Self::PublicKey: Mul<Self::SecretKey, Output = Self::PublicKey>,
    for<'a, 'b> &'a Self::PublicKey: Mul<&'b Self::SecretKey, Output = Self::PublicKey>,
    for<'a> &'a Self::SecretKey: Neg<Output = Self::SecretKey>,
    for<'a, 'b> &'a Self::SecretKey: Add<&'b Self::SecretKey, Output = Self::SecretKey>,
    for<'a, 'b> &'a Self::SecretKey: Sub<&'b Self::SecretKey, Output = Self::SecretKey>,
    for<'a, 'b> &'a Self::SecretKey: Mul<&'b Self::SecretKey, Output = Self::SecretKey>,
    for<'a, 'b> &'a Self::SecretKey: Div<
        &'b Self::SecretKey,
        Output = Result<Self::SecretKey, <Self::SecretKey as Field>::InvError>,
    >,
{
}

// A cyclic group trivially implements a key-homomorphic NIKE.
impl<T: CyclicGroup> KeyHomomorphicNike for T
where
    T::Element: ZeroizeOnDrop + Serializable,
    T::Multiplicity: Sampling + ZeroizeOnDrop + Serializable,
    for<'a> &'a T::Element: Neg<Output = T::Element>,
    for<'a, 'b> &'a T::Element: Add<&'b T::Element, Output = T::Element>,
    for<'a, 'b> &'a T::Element: Sub<&'b T::Element, Output = T::Element>,
    for<'a, 'b> &'a T::Element: Mul<T::Multiplicity, Output = T::Element>,
    for<'a, 'b> &'a T::Element: Mul<&'b T::Multiplicity, Output = T::Element>,
    for<'a> &'a T::Multiplicity: Neg<Output = T::Multiplicity>,
    for<'a, 'b> &'a T::Multiplicity: Add<&'b T::Multiplicity, Output = T::Multiplicity>,
    for<'a, 'b> &'a T::Multiplicity: Sub<&'b T::Multiplicity, Output = T::Multiplicity>,
    for<'a, 'b> &'a T::Multiplicity: Mul<&'b T::Multiplicity, Output = T::Multiplicity>,
    for<'a, 'b> &'a T::Multiplicity: Div<
        &'b T::Multiplicity,
        Output = Result<T::Multiplicity, <T::Multiplicity as Field>::InvError>,
    >,
{
}

/// Key-Encapsulation Mechanism.
pub trait KEM<const KEY_LENGTH: usize>: Name {
    type Encapsulation: PartialEq + Serializable;
    type EncapsulationKey: PartialEq + Serializable;
    type DecapsulationKey: ZeroizeOnDrop + Serializable;

    type Error: std::error::Error;

    /// The length of the encapsulated session key.
    const KEY_LENGTH: usize = KEY_LENGTH;

    /// Generates a new random keypair.
    fn keygen(
        rng: &mut impl CryptoRng,
    ) -> Result<(Self::DecapsulationKey, Self::EncapsulationKey), Self::Error>;

    /// Generates an encapsulation of a random session key, and returns both the
    /// key and its encapsulation.
    fn enc(
        ek: &Self::EncapsulationKey,
        rng: &mut impl CryptoRng,
    ) -> Result<(SymmetricKey<KEY_LENGTH>, Self::Encapsulation), Self::Error>;

    /// Attempts opening the given encapsulation. Upon failure to decapsulate,
    /// returns a random session key.
    fn dec(
        dk: &Self::DecapsulationKey,
        enc: &Self::Encapsulation,
    ) -> Result<SymmetricKey<KEY_LENGTH>, Self::Error>;
}

pub trait SeedableKEM<const SEED_LENGTH: usize, const KEY_LENGTH: usize>: KEM<KEY_LENGTH> {
    const SEED_LENGTH: usize = SEED_LENGTH;

    fn keygen_from_seed(
        seed: &Secret<SEED_LENGTH>,
    ) -> Result<(Self::DecapsulationKey, Self::EncapsulationKey), Self::Error>;
}

impl<const SEED_LENGTH: usize, const KEY_LENGTH: usize, T: KEM<KEY_LENGTH>>
    SeedableKEM<SEED_LENGTH, KEY_LENGTH> for T
where
    T::DecapsulationKey: Seedable<SEED_LENGTH>,
    T::EncapsulationKey: for<'z> From<&'z Self::DecapsulationKey>,
{
    fn keygen_from_seed(
        seed: &Secret<SEED_LENGTH>,
    ) -> Result<(Self::DecapsulationKey, Self::EncapsulationKey), Self::Error> {
        let dk = Self::DecapsulationKey::from_seed(seed);
        let ek = Self::EncapsulationKey::from(&dk);
        Ok((dk, ek))
    }
}

/// Public-Key Encryption.
pub trait PKE: Name {
    type Ciphertext: PartialEq + Serializable;
    type PublicKey: Serializable;
    type SecretKey: ZeroizeOnDrop + Serializable;
    type Error: std::error::Error;

    fn keygen(rng: &mut impl CryptoRng) -> Result<(Self::SecretKey, Self::PublicKey), Self::Error>;

    fn encrypt(
        pk: &Self::PublicKey,
        ad: &[u8],
        ptx: &[u8],
        rng: &mut impl CryptoRng,
    ) -> Result<Self::Ciphertext, Self::Error>;

    fn decrypt(
        sk: &Self::SecretKey,
        ad: &[u8],
        ctx: &Self::Ciphertext,
    ) -> Result<Zeroizing<Vec<u8>>, Self::Error>;
}

pub trait SignatureScheme: Name {
    type Signature: PartialEq + Serializable;
    type VerifyingKey: PartialEq + Serializable;
    type SigningKey: ZeroizeOnDrop + Serializable;
    type Error: std::error::Error;

    fn keygen(
        rng: &mut impl CryptoRng,
    ) -> Result<(Self::SigningKey, Self::VerifyingKey), Self::Error>;

    fn sign(
        sk: &Self::SigningKey,
        msg: &[u8],
        rng: &mut impl CryptoRng,
    ) -> Result<Self::Signature, Self::Error>;

    fn verify(
        vk: &Self::VerifyingKey,
        msg: &[u8],
        sig: &Self::Signature,
    ) -> Result<(), Self::Error>;
}

impl<T: SignatureScheme> AuthenticationScheme for T {
    type ProvingKey = T::SigningKey;
    type VerifyingKey = T::VerifyingKey;
    type Proof = T::Signature;
    type Error = T::Error;

    fn keygen(
        rng: &mut impl CryptoRng,
    ) -> Result<(Self::ProvingKey, Self::VerifyingKey), Self::Error> {
        <Self as SignatureScheme>::keygen(rng)
    }

    fn prove(
        sk: &Self::ProvingKey,
        msg: &[u8],
        rng: &mut impl CryptoRng,
    ) -> Result<Self::Proof, Self::Error> {
        Self::sign(sk, msg, rng)
    }

    fn verify(vk: &Self::VerifyingKey, msg: &[u8], seal: &Self::Proof) -> Result<(), Self::Error> {
        Self::verify(vk, msg, seal)
    }
}

#[cfg(feature = "test-utils")]
pub mod benches {
    use crate::{
        bytes_ser_de::bench::bench_serialization,
        traits::asymmetric::{SignatureScheme, KEM, NIKE},
        CsRng,
    };
    use criterion::Criterion;

    pub fn bench_nike<Nike: NIKE>(name: &str, c: &mut Criterion) {
        let mut rng = CsRng::from_entropy().unwrap();

        let (sk, pk) = Nike::keygen(&mut rng).unwrap();

        c.bench_function(&format!("{}/Keygen", name), |b| {
            b.iter(|| Nike::keygen(&mut rng).unwrap());
        });

        c.bench_function(&format!("{}/Shared Secret", name), |b| {
            b.iter(|| Nike::shared_secret(&sk, &pk).unwrap());
        });

        bench_serialization(&format!("{} SK", name), &sk, c);
        bench_serialization(&format!("{} PK", name), &pk, c);
    }

    pub fn bench_kem<const KEY_LENGTH: usize, Kem: KEM<KEY_LENGTH>>(name: &str, c: &mut Criterion) {
        let mut rng = CsRng::from_entropy().unwrap();
        let (dk, ek) = Kem::keygen(&mut rng).unwrap();
        let (_key, enc) = Kem::enc(&ek, &mut rng).unwrap();

        c.bench_function(&format!("{}/Keygen", name), |b| {
            b.iter(|| Kem::keygen(&mut rng).unwrap());
        });

        c.bench_function(&format!("{}/Encapsulation", name), |b| {
            b.iter(|| Kem::enc(&ek, &mut rng).unwrap());
        });

        c.bench_function(&format!("{}/Decapsulation", name), |b| {
            b.iter(|| Kem::dec(&dk, &enc).unwrap());
        });

        bench_serialization(&format!("{} DK", name), &dk, c);
        bench_serialization(&format!("{} EK", name), &ek, c);
    }

    pub fn bench_signature<Sig: SignatureScheme>(name: &str, c: &mut Criterion) {
        let mut rng = CsRng::from_entropy().unwrap();
        let msg = rng.draw::<32>();
        let (sk, vk) = Sig::keygen(&mut rng).unwrap();
        let sig = Sig::sign(&sk, &msg, &mut rng).unwrap();

        c.bench_function(&format!("{}/Keygen", name), |b| {
            b.iter(|| Sig::keygen(&mut rng).unwrap());
        });

        c.bench_function(&format!("{}/Sign", name), |b| {
            b.iter(|| Sig::sign(&sk, &msg, &mut rng).unwrap());
        });

        c.bench_function(&format!("{}/Verify", name), |b| {
            b.iter(|| Sig::verify(&vk, &msg, &sig).unwrap());
        });

        bench_serialization(&format!("{} SK", name), &sk, c);
        bench_serialization(&format!("{} VK", name), &vk, c);
    }
}
