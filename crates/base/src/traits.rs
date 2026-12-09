use crate::{
    bytes_ser_de::{Deserializer, Serializable, Serializer},
    reexport::rand_core::CryptoRng,
    Secret,
};
use std::{
    fmt::Debug,
    marker::PhantomData,
    ops::{Add, AddAssign, Deref, Div, Mul, MulAssign, Neg, Sub, SubAssign},
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

mod asymmetric;
#[macro_use]
mod symmetric;

pub use asymmetric::*;
pub use symmetric::*;

pub mod macros;
pub mod providers;
pub mod tests;

pub trait Name: Copy + Clone + Debug + PartialEq + Eq {}

/// Fixed-size cryptographic bytes.
pub trait FixedSizeCBytes<const LENGTH: usize>: Sized {
    const LENGTH: usize = LENGTH;

    type Error: std::error::Error;

    fn write(&self, buf: &mut [u8; LENGTH]) -> Result<(), Self::Error>;
    fn read(buf: &[u8; LENGTH]) -> Result<Self, Self::Error>;
}

/// Fixed-size cryptographic secret bytes.
pub trait SecretCBytes<const LENGTH: usize>: FixedSizeCBytes<LENGTH> + ZeroizeOnDrop {}

pub trait Sampling {
    /// Returns a fresh uniformly-random element.
    fn random(rng: &mut impl CryptoRng) -> Self;
}

pub trait Seedable<const LENGTH: usize> {
    const SEED_LENGTH: usize = LENGTH;

    /// Returns a fresh element deterministically computed from the given seed.
    fn from_seed(seed: &Secret<LENGTH>) -> Self;
}

pub trait Zero {
    fn zero() -> Self;
    fn is_zero(&self) -> bool;
}

pub trait One {
    fn one() -> Self;
    fn is_one(&self) -> bool;
}

/// A monoid is a set of elements endowed with an associative binary operation
/// for which there exists a neutral element in this group.
pub trait Monoid: Sized + Eq + PartialEq {
    /// Neutral element.
    fn id() -> Self;
    /// Monoidal operation.
    fn op(&self, rhs: &Self) -> Self;
}

/// A group is a set of elements endowed with a binary operation for which there
/// exists a neutral element in this group and for which each element has an
/// inverse.
pub trait Group: Monoid {
    fn invert(&self) -> Self;
}

/// An Abelian group is a group which operation is commutative.
///
/// We therefore use the standard + and - to represent the group operation and
/// inversion.
pub trait AbelianGroup:
    Group
    + Add<Output = Self>
    + AddAssign
    + Neg
    + Sub<Output = Self>
    + SubAssign
    + for<'a> Add<&'a Self, Output = Self>
    + for<'a> Sub<&'a Self, Output = Self>
where
    for<'a> &'a Self: Neg<Output = Self>,
    for<'a, 'b> &'a Self: Add<&'b Self, Output = Self>,
    for<'a, 'b> &'a Self: Sub<&'b Self, Output = Self>,
{
}

// In an Abelian group, the neutral element is associated to 0.
impl<T: AbelianGroup> Zero for T
where
    for<'a> &'a Self: Neg<Output = Self>,
    for<'a, 'b> &'a Self: Add<&'b Self, Output = Self>,
    for<'a, 'b> &'a Self: Sub<&'b Self, Output = Self>,
{
    fn zero() -> Self {
        <Self as Monoid>::id()
    }

    fn is_zero(&self) -> bool {
        self == &Self::zero()
    }
}

/// A ring is an Abelian group endowed with a monoidal operation that
/// distributes over the group operation.
pub trait Ring: AbelianGroup
where
    for<'a> &'a Self: Neg<Output = Self>,
    for<'a, 'b> &'a Self: Add<&'b Self, Output = Self>,
    for<'a, 'b> &'a Self: Sub<&'b Self, Output = Self>,
{
    fn id() -> Self;
    fn op(&self, rhs: &Self) -> Self;
}

/// A field is a set of elements endowed with two binary operations (+ and *),
/// such that it is an Abelian group for the addition, and its non-zero elements
/// form an Abelian group for the multiplication.
pub trait Field:
    Ring
    + Neg<Output = Self>
    + Mul<Output = Self>
    + MulAssign
    + Div<Output = Result<Self, Self::InvError>>
    + for<'a> Mul<&'a Self, Output = Self>
    + for<'a> Div<&'a Self, Output = Result<Self, Self::InvError>>
where
    for<'a> &'a Self: Neg<Output = Self>,
    for<'a, 'b> &'a Self: Add<&'b Self, Output = Self>,
    for<'a, 'b> &'a Self: Sub<&'b Self, Output = Self>,
    for<'a, 'b> &'a Self: Mul<&'b Self, Output = Self>,
    for<'a, 'b> &'a Self: Div<&'b Self, Output = Result<Self, Self::InvError>>,
{
    /// Error thrown by the inversion for the multiplicative law.
    type InvError: std::error::Error;

    /// Inverse operation for the multiplicative law.
    fn invert(&self) -> Result<Self, Self::InvError>;
}

// In a field, the neutral element for the multiplicative operation is
// associated to 1.
impl<T: Field> One for T
where
    for<'a> &'a Self: Neg<Output = Self>,
    for<'a, 'b> &'a Self: Add<&'b Self, Output = Self>,
    for<'a, 'b> &'a Self: Sub<&'b Self, Output = Self>,
    for<'a, 'b> &'a Self: Mul<&'b Self, Output = Self>,
    for<'a, 'b> &'a Self: Div<&'b Self, Output = Result<Self, <Self as Field>::InvError>>,
{
    fn one() -> Self {
        <Self as Ring>::id()
    }

    fn is_one(&self) -> bool {
        self == &Self::one()
    }
}

/// A cyclic group is a group in which there exists a generator element g such
/// that: for each element, there exists a multiplicity m such that this element
/// can be obtained by folding m instances of g with the group operation.
///
/// Noting m·g the operation of folding m instances of g, we have:
///
/// ∀ p ∈ G, ∃ m : p = m·g
///
/// By associativity of the group operation, a generated group is also an
/// Abelian group.
pub trait CyclicGroup: Name
where
    for<'a> &'a Self::Element: Neg<Output = Self::Element>,
    for<'a, 'b> &'a Self::Element: Add<&'b Self::Element, Output = Self::Element>,
    for<'a, 'b> &'a Self::Element: Sub<&'b Self::Element, Output = Self::Element>,
    for<'a, 'b> &'a Self::Element: Mul<Self::Multiplicity, Output = Self::Element>,
    for<'a, 'b> &'a Self::Element: Mul<&'b Self::Multiplicity, Output = Self::Element>,
    for<'a> &'a Self::Multiplicity: Neg<Output = Self::Multiplicity>,
    for<'a, 'b> &'a Self::Multiplicity: Add<&'b Self::Multiplicity, Output = Self::Multiplicity>,
    for<'a, 'b> &'a Self::Multiplicity: Sub<&'b Self::Multiplicity, Output = Self::Multiplicity>,
    for<'a, 'b> &'a Self::Multiplicity: Mul<&'b Self::Multiplicity, Output = Self::Multiplicity>,
    for<'a, 'b> &'a Self::Multiplicity: Div<
        &'b Self::Multiplicity,
        Output = Result<Self::Multiplicity, <Self::Multiplicity as Field>::InvError>,
    >,
{
    type Element: AbelianGroup
        + One
        + From<Self::Multiplicity>
        + for<'a> From<&'a Self::Multiplicity>
        + Mul<Self::Multiplicity, Output = Self::Element>
        + for<'a> Mul<&'a Self::Multiplicity, Output = Self::Element>;
    type Multiplicity: Field;
}

/// A trait encompassing both signature and MAC schemes.
pub trait AuthenticationScheme: Sized + Name {
    type ProvingKey;
    type VerifyingKey;
    type Proof: Serializable;
    type Error: std::error::Error;

    fn keygen(
        rng: &mut impl CryptoRng,
    ) -> Result<(Self::ProvingKey, Self::VerifyingKey), Self::Error>;

    fn prove(
        sk: &Self::ProvingKey,
        msg: &[u8],
        rng: &mut impl CryptoRng,
    ) -> Result<Self::Proof, Self::Error>;

    fn verify(vk: &Self::VerifyingKey, msg: &[u8], seal: &Self::Proof) -> Result<(), Self::Error>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seal<S: AuthenticationScheme, T: Serializable> {
    v: Zeroizing<Vec<u8>>,
    p: S::Proof,
    t: PhantomData<T>,
}

/// An authentication proof linking some authenticated data to the key used to
/// prove its authenticity.
// TODO: the verification key must be comparable. Since MAC keys are secret, we
//       must use a constant-time equality check.
pub struct AuthenticationProof<'a, K: 'a, T>(&'a K, T);

/// A data which authenticity has been verified.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct AuthenticatedData<T>(T);

impl<T> Deref for AuthenticatedData<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<'a, K: 'a, T> AuthenticationProof<'a, K, T> {
    /// Return the verification key under which this data was authenticated.
    pub fn verification_key(&self) -> &'a K {
        self.0
    }

    /// Return the authenticated data.
    pub fn data(&self) -> &T {
        &self.1
    }

    /// Escape hatch in case the proving key cannot outlive the authenticated
    /// data. Loses the link to this key (alternatively, consider cloning the
    /// proving key).
    pub fn into_inner(self) -> AuthenticatedData<T> {
        AuthenticatedData(self.1)
    }
}

impl<S: AuthenticationScheme, T: Serializable> Seal<S, T> {
    /// Seal the given data under the given proving key.
    pub fn new<E: std::error::Error + From<S::Error> + From<T::Error>>(
        k: &S::ProvingKey,
        v: &T,
        rng: &mut impl CryptoRng,
    ) -> Result<Self, E> {
        let v = v.serialize()?;
        let p = S::prove(k, &v, rng)?;
        Ok(Self {
            v,
            p,
            t: PhantomData,
        })
    }

    /// Attempt opening this seal with the given key.
    pub fn open<'a, E>(
        &self,
        k: &'a S::VerifyingKey,
    ) -> Result<AuthenticationProof<'a, S::VerifyingKey, T>, E>
    where
        E: std::error::Error + From<S::Error> + From<T::Error>,
    {
        S::verify(k, &self.v, &self.p)?;
        Ok(AuthenticationProof(k, T::deserialize(&self.v)?))
    }
}

impl<S: AuthenticationScheme, T: Serializable> Serializable for Seal<S, T> {
    type Error = <S::Proof as Serializable>::Error;

    fn length(&self) -> usize {
        self.v.length() + self.p.length()
    }

    fn write(&self, ser: &mut Serializer) -> Result<usize, Self::Error> {
        Ok(self.v.write(ser)? + self.p.write(ser)?)
    }

    fn read(de: &mut Deserializer) -> Result<Self, Self::Error> {
        Ok(Self {
            v: de.read()?,
            // Explicit type needed for error-type inference.
            p: de.read::<S::Proof>()?,
            t: PhantomData,
        })
    }
}

/// This trait aims to cover both asymmetric and symmetric encryption schemes.
/// It uses associated data since it is a strict generalization from regular
/// encryption schemes.
pub trait EncryptionScheme: Name {
    type Ek: Serializable;
    type Dk: Serializable;
    type Ciphertext: Debug + PartialEq + Serializable;
    type Error: std::error::Error;

    fn keygen(rng: &mut impl CryptoRng) -> Result<(Self::Dk, Self::Ek), Self::Error>;

    fn encrypt(
        pk: &Self::Ek,
        ad: &[u8],
        ptx: &[u8],
        rng: &mut impl CryptoRng,
    ) -> Result<Self::Ciphertext, Self::Error>;

    fn decrypt(
        sk: &Self::Dk,
        ad: &[u8],
        ctx: &Self::Ciphertext,
    ) -> Result<Zeroizing<Vec<u8>>, Self::Error>;
}

impl<S: PKE> EncryptionScheme for S {
    type Ek = S::PublicKey;

    type Dk = S::SecretKey;

    type Ciphertext = S::Ciphertext;

    type Error = S::Error;

    fn keygen(rng: &mut impl CryptoRng) -> Result<(Self::Dk, Self::Ek), Self::Error> {
        S::keygen(rng)
    }

    fn encrypt(
        pk: &Self::Ek,
        ad: &[u8],
        ptx: &[u8],
        rng: &mut impl CryptoRng,
    ) -> Result<Self::Ciphertext, Self::Error> {
        S::encrypt(pk, ad, ptx, rng)
    }

    fn decrypt(
        sk: &Self::Dk,
        ad: &[u8],
        ctx: &Self::Ciphertext,
    ) -> Result<Zeroizing<Vec<u8>>, Self::Error> {
        S::decrypt(sk, ad, ctx)
    }
}

#[derive(Debug, PartialEq, Eq, Hash)]
pub struct Ciphertext<S: EncryptionScheme, T: Serializable> {
    bytes: S::Ciphertext,
    t: PhantomData<(S, T)>,
}

impl<S: EncryptionScheme, T: Serializable> Ciphertext<S, T> {
    pub fn new<Error: From<S::Error> + From<T::Error>>(
        ek: &S::Ek,
        ad: &[u8],
        ptx: &T,
        rng: &mut impl CryptoRng,
    ) -> Result<Self, Error> {
        let mut ptx = ptx.serialize()?;
        let ctx = S::encrypt(ek, ad, &ptx, rng).map_err(Error::from);
        ptx.zeroize();
        ctx.map(|bytes| Self {
            bytes,
            t: PhantomData,
        })
    }

    pub fn decrypt<Error: From<S::Error> + From<T::Error>>(
        &self,
        dk: &S::Dk,
        ad: &[u8],
    ) -> Result<T, Error> {
        let mut ptx = S::decrypt(dk, ad, &self.bytes)?;
        let t = T::deserialize(&ptx).map_err(Error::from);
        ptx.zeroize();
        t
    }
}

impl<S: EncryptionScheme, T: Serializable> Serializable for Ciphertext<S, T> {
    type Error = <S::Ciphertext as Serializable>::Error;

    fn length(&self) -> usize {
        self.bytes.length()
    }

    fn write(&self, ser: &mut Serializer) -> Result<usize, Self::Error> {
        self.bytes.write(ser)
    }

    fn read(de: &mut Deserializer) -> Result<Self, Self::Error> {
        de.read().map(|bytes| Self {
            bytes,
            t: PhantomData,
        })
    }
}
