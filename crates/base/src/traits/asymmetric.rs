use std::{
    marker::PhantomData,
    ops::{Add, Div, Mul, Neg, Sub},
};

use zeroize::Zeroizing;

use crate::{
    bytes_ser_de::{Deserializer, Serializable, Serializer},
    reexport::{rand_core::CryptoRngCore, zeroize::ZeroizeOnDrop},
    traits::{CyclicGroup, Field, One, Sampling, Seedable},
    Error, Secret, SymmetricKey,
};

pub mod cyclic_group_to_kem;
pub mod kem_combiner;
pub mod kem_to_pke;

/// Non-Interactive Key Exchange.
pub trait NIKE {
    type SecretKey: ZeroizeOnDrop;
    type PublicKey: Serializable + for<'z> From<&'z Self::SecretKey>;

    /// The shared secret is not always a symmetric key, as such it is not
    /// required to be uniformly-random over its domain and is not always
    /// suitable to use as a symmetric key. However, provided it contains enough
    /// entropy, it is suitable to use as a KDF seed.
    type SharedSecret: ZeroizeOnDrop;

    type Error: std::error::Error;

    /// Generates a new random keypair.
    fn keygen(
        rng: &mut impl CryptoRngCore,
    ) -> Result<(Self::SecretKey, Self::PublicKey), Self::Error>;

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
    T::Multiplicity: Sampling + ZeroizeOnDrop,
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

    fn keygen(
        rng: &mut impl CryptoRngCore,
    ) -> Result<(Self::SecretKey, Self::PublicKey), Self::Error> {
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
    T::Multiplicity: Sampling + ZeroizeOnDrop,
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
pub trait KEM<const KEY_LENGTH: usize> {
    type Encapsulation: PartialEq + Serializable;
    type EncapsulationKey: PartialEq + Serializable;
    type DecapsulationKey: ZeroizeOnDrop;

    type Error: std::error::Error;

    /// The length of the encapsulated session key.
    const KEY_LENGTH: usize = KEY_LENGTH;

    /// Generates a new random keypair.
    fn keygen(
        rng: &mut impl CryptoRngCore,
    ) -> Result<(Self::DecapsulationKey, Self::EncapsulationKey), Self::Error>;

    /// Generates an encapsulation of a random session key, and returns both the
    /// key and its encapsulation.
    fn enc(
        ek: &Self::EncapsulationKey,
        rng: &mut impl CryptoRngCore,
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
pub trait PKE {
    type Plaintext;
    type Ciphertext: PartialEq + Serializable;
    type PublicKey: Serializable;
    type SecretKey: ZeroizeOnDrop;
    type Error: std::error::Error;

    fn keygen(
        rng: &mut impl CryptoRngCore,
    ) -> Result<(Self::SecretKey, Self::PublicKey), Self::Error>;

    fn encrypt(
        pk: &Self::PublicKey,
        ptx: &[u8],
        rng: &mut impl CryptoRngCore,
    ) -> Result<Self::Ciphertext, Self::Error>;

    fn decrypt(
        sk: &Self::SecretKey,
        ctx: &Self::Ciphertext,
    ) -> Result<Self::Plaintext, Self::Error>;
}

pub trait SignatureScheme {
    type Signature: PartialEq + Serializable;
    type VerifyingKey: PartialEq + Serializable;
    type SigningKey: ZeroizeOnDrop;
    type Error: std::error::Error;

    fn keygen(
        rng: &mut impl CryptoRngCore,
    ) -> Result<(Self::SigningKey, Self::VerifyingKey), Self::Error>;

    fn sign(
        sk: &Self::SigningKey,
        msg: &[u8],
        rng: &mut impl CryptoRngCore,
    ) -> Result<Self::Signature, Self::Error>;

    fn verify(
        vk: &Self::VerifyingKey,
        msg: &[u8],
        sig: &Self::Signature,
    ) -> Result<(), Self::Error>;
}

pub struct Seal<S: SignatureScheme, T> {
    v: Zeroizing<Vec<u8>>,
    s: S::Signature,
    t: PhantomData<T>,
}

impl<S: SignatureScheme, T: Serializable> Seal<S, T> {
    pub fn new<E>(sk: &S::SigningKey, v: &T, rng: &mut impl CryptoRngCore) -> Result<Self, E>
    where
        E: std::error::Error + From<S::Error> + From<T::Error>,
    {
        let v = v.serialize()?;
        let s = S::sign(sk, &v, rng)?;
        Ok(Self {
            v,
            s,
            t: PhantomData,
        })
    }

    pub fn open<E>(&self, vk: &S::VerifyingKey) -> Result<T, E>
    where
        E: std::error::Error + From<S::Error> + From<T::Error>,
    {
        S::verify(vk, &self.v, &self.s)?;
        Ok(T::deserialize(&self.v)?)
    }
}

impl<S: SignatureScheme, T> Serializable for Seal<S, T> {
    type Error = <S::Signature as Serializable>::Error;

    fn length(&self) -> usize {
        self.v.length() + self.s.length()
    }

    fn write(&self, ser: &mut Serializer) -> Result<usize, Self::Error> {
        Ok(self.v.write(ser)? + self.s.write(ser)?)
    }

    fn read(de: &mut Deserializer) -> Result<Self, Self::Error> {
        Ok(Self {
            v: de.read()?,
            // Explicit type needed for error-type inference.
            s: de.read::<S::Signature>()?,
            t: PhantomData,
        })
    }
}
