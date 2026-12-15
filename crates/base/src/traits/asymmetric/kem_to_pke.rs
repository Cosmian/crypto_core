use crate::{
    reexport::zeroize::Zeroizing,
    traits::symmetric::{AEAD_InPlace, AEAD, XOF},
};

use super::*;
use std::{
    fmt::{Debug, Display},
    marker::PhantomData,
};

pub use error::{PkeError, SealBoxError};

/// Generic implementation of a PKE from a KEM and an AE sharing the same key
/// length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GenericPKE<
    const KEY_LENGTH: usize,
    const NONCE_LENGTH: usize,
    const TAG_LENGTH: usize,
    Kem: KEM<KEY_LENGTH>,
    E: AEAD<KEY_LENGTH, NONCE_LENGTH, TAG_LENGTH>,
>(PhantomData<(Kem, E)>);

impl<
        const KEY_LENGTH: usize,
        const NONCE_LENGTH: usize,
        const TAG_LENGTH: usize,
        Kem: KEM<KEY_LENGTH>,
        E: AEAD<KEY_LENGTH, NONCE_LENGTH, TAG_LENGTH>,
    > Name for GenericPKE<KEY_LENGTH, NONCE_LENGTH, TAG_LENGTH, Kem, E>
{
}

impl<
        const KEY_LENGTH: usize,
        const NONCE_LENGTH: usize,
        const TAG_LENGTH: usize,
        Kem: KEM<KEY_LENGTH>,
        E: AEAD<KEY_LENGTH, NONCE_LENGTH, TAG_LENGTH>,
    > PKE for GenericPKE<KEY_LENGTH, NONCE_LENGTH, TAG_LENGTH, Kem, E>
{
    type Ciphertext = (Kem::Encapsulation, Vec<u8>);
    type PublicKey = Kem::EncapsulationKey;
    type SecretKey = Kem::DecapsulationKey;
    type Error = PkeError<KEY_LENGTH, NONCE_LENGTH, TAG_LENGTH, Kem, E>;

    fn keygen(rng: &mut impl CryptoRng) -> Result<(Self::SecretKey, Self::PublicKey), Self::Error> {
        Kem::keygen(rng).map_err(Self::Error::Kem)
    }

    fn encrypt(
        pk: &Self::PublicKey,
        ad: &[u8],
        ptx: &[u8],
        rng: &mut impl CryptoRng,
    ) -> Result<Self::Ciphertext, Self::Error> {
        let (key, enc) = Kem::enc(pk, rng).map_err(Self::Error::Kem)?;
        let mut nonce = [0; NONCE_LENGTH];
        rng.fill_bytes(&mut nonce);
        let ctx = E::encrypt(&key, ptx, &nonce, ad).map_err(Self::Error::Ae)?;
        Ok((enc, ctx))
    }

    fn decrypt(
        sk: &Self::SecretKey,
        ad: &[u8],
        ctx: &Self::Ciphertext,
    ) -> Result<Zeroizing<Vec<u8>>, Self::Error> {
        let key = Kem::dec(sk, &ctx.0).map_err(Self::Error::Kem)?;
        let ptx = E::decrypt(&key, ctx.1.as_ref(), ad).map_err(Self::Error::Ae)?;
        Ok(ptx)
    }
}

/// Generic implementation of a seal-box from a KEM, a XOF and an AE where the
/// KEM and the AE share the same key length.
///
/// A seal-box is a kind of PKE that derives the nonce used in the AE using a
/// XOF, the receiver's public key and the session-key encapsulation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealBox<
    const KEY_LENGTH: usize,
    const NONCE_LENGTH: usize,
    const TAG_LENGTH: usize,
    Kem: KEM<KEY_LENGTH>,
    H: XOF,
    E: AEAD_InPlace<KEY_LENGTH, NONCE_LENGTH, TAG_LENGTH>,
>(PhantomData<(Kem, H, E)>);

impl<
        const KEY_LENGTH: usize,
        const NONCE_LENGTH: usize,
        const TAG_LENGTH: usize,
        Kem: KEM<KEY_LENGTH>,
        H: XOF,
        E: AEAD_InPlace<KEY_LENGTH, NONCE_LENGTH, TAG_LENGTH>,
    > Name for SealBox<KEY_LENGTH, NONCE_LENGTH, TAG_LENGTH, Kem, H, E>
{
}

impl<
        const KEY_LENGTH: usize,
        const NONCE_LENGTH: usize,
        const TAG_LENGTH: usize,
        Kem: KEM<KEY_LENGTH>,
        H: XOF,
        E: AEAD_InPlace<KEY_LENGTH, NONCE_LENGTH, TAG_LENGTH>,
    > SealBox<KEY_LENGTH, NONCE_LENGTH, TAG_LENGTH, Kem, H, E>
{
    fn get_nonce(
        ek: &Kem::EncapsulationKey,
        enc: &Kem::Encapsulation,
    ) -> Result<[u8; NONCE_LENGTH], SealBoxError<KEY_LENGTH, NONCE_LENGTH, TAG_LENGTH, Kem, H, E>>
    {
        let mut nonce = [0; NONCE_LENGTH];
        H::hash(
            vec![
                &enc.serialize().map_err(SealBoxError::KemEncSerialization)?,
                &ek.serialize().map_err(SealBoxError::KemPkSerialization)?,
            ],
            &mut nonce,
        )
        .map_err(SealBoxError::Xof)?;
        Ok(nonce)
    }
}

impl<
        const KEY_LENGTH: usize,
        const NONCE_LENGTH: usize,
        const TAG_LENGTH: usize,
        Kem: Debug + KEM<KEY_LENGTH>,
        H: XOF,
        E: AEAD_InPlace<KEY_LENGTH, NONCE_LENGTH, TAG_LENGTH>,
    > PKE for SealBox<KEY_LENGTH, NONCE_LENGTH, TAG_LENGTH, Kem, H, E>
where
    Kem::Encapsulation: Debug,
    Kem::EncapsulationKey: Debug + for<'a> From<&'a Kem::DecapsulationKey>,
{
    // CIPHERTEXT = ENCAPSULATION + TAG || ENCRYPTED PLAINTEXT
    type Ciphertext = (Kem::Encapsulation, Vec<u8>);
    type PublicKey = Kem::EncapsulationKey;
    type SecretKey = Kem::DecapsulationKey;
    type Error = SealBoxError<KEY_LENGTH, NONCE_LENGTH, TAG_LENGTH, Kem, H, E>;

    fn keygen(rng: &mut impl CryptoRng) -> Result<(Self::SecretKey, Self::PublicKey), Self::Error> {
        Kem::keygen(rng).map_err(Self::Error::Kem)
    }

    fn encrypt(
        pk: &Self::PublicKey,
        ad: &[u8],
        ptx: &[u8],
        rng: &mut impl CryptoRng,
    ) -> Result<Self::Ciphertext, Self::Error> {
        let (key, enc) = Kem::enc(pk, rng).map_err(Self::Error::Kem)?;
        let nonce = Self::get_nonce(pk, &enc)?;
        let mut ctx = vec![0; TAG_LENGTH + ptx.len()];
        ctx[TAG_LENGTH..].copy_from_slice(ptx);
        let tag = E::encrypt_in_place(&key, &mut ctx[TAG_LENGTH..], &nonce, ad)
            .map_err(Self::Error::Ae)?;
        ctx[..TAG_LENGTH].copy_from_slice(&tag);
        Ok((enc, ctx))
    }

    fn decrypt(
        sk: &Self::SecretKey,
        ad: &[u8],
        ctx: &Self::Ciphertext,
    ) -> Result<Zeroizing<Vec<u8>>, Self::Error> {
        if ctx.1.len() < TAG_LENGTH {
            return Err(Self::Error::AeCtxLength(ctx.1.len()));
        }
        let key = Kem::dec(sk, &ctx.0).map_err(Self::Error::Kem)?;
        let nonce = Self::get_nonce(&Kem::EncapsulationKey::from(sk), &ctx.0)?;
        let mut ptx = Zeroizing::new(vec![0; ctx.1.len() - TAG_LENGTH]);
        ptx.copy_from_slice(&ctx.1[TAG_LENGTH..]);
        E::decrypt_in_place(
            &key,
            &mut ptx,
            &nonce,
            &<[u8; TAG_LENGTH]>::try_from(&ctx.1[..TAG_LENGTH]).unwrap(),
            ad,
        )
        .map_err(Self::Error::Ae)?;
        Ok(ptx)
    }
}

mod error {
    use super::*;

    #[derive(Debug)]
    pub enum PkeError<
        const KEY_LENGTH: usize,
        const NONCE_LENGTH: usize,
        const TAG_LENGTH: usize,
        Kem: KEM<KEY_LENGTH>,
        Ae: AEAD<KEY_LENGTH, NONCE_LENGTH, TAG_LENGTH>,
    > {
        Kem(Kem::Error),
        Ae(Ae::Error),
        AeCtxLength(usize),
    }

    impl<
            const KEY_LENGTH: usize,
            const NONCE_LENGTH: usize,
            const TAG_LENGTH: usize,
            Kem: KEM<KEY_LENGTH>,
            E: AEAD<KEY_LENGTH, NONCE_LENGTH, TAG_LENGTH>,
        > Display for PkeError<KEY_LENGTH, NONCE_LENGTH, TAG_LENGTH, Kem, E>
    {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                Self::Kem(e) => write!(f, "KEM error in PKE: {e}"),
                Self::Ae(e) => write!(f, "AE error in PKE: {e}"),
                Self::AeCtxLength(l) => write!(
                    f,
                    "AE ciphertext length error in PKE: {l} given, should be more than {TAG_LENGTH}"
                ),
            }
        }
    }

    impl<
            const KEY_LENGTH: usize,
            const NONCE_LENGTH: usize,
            const TAG_LENGTH: usize,
            Kem: Debug + KEM<KEY_LENGTH>,
            E: Debug + AEAD<KEY_LENGTH, NONCE_LENGTH, TAG_LENGTH>,
        > std::error::Error for PkeError<KEY_LENGTH, NONCE_LENGTH, TAG_LENGTH, Kem, E>
    {
    }

    #[derive(Debug)]
    pub enum SealBoxError<
        const KEY_LENGTH: usize,
        const NONCE_LENGTH: usize,
        const TAG_LENGTH: usize,
        Kem: KEM<KEY_LENGTH>,
        H: XOF,
        Ae: AEAD_InPlace<KEY_LENGTH, NONCE_LENGTH, TAG_LENGTH>,
    > {
        Kem(Kem::Error),
        KemEncSerialization(<Kem::Encapsulation as Serializable>::Error),
        KemPkSerialization(<Kem::EncapsulationKey as Serializable>::Error),
        Xof(H::Error),
        Ae(Ae::Error),
        AeCtxLength(usize),
    }

    impl<
            const KEY_LENGTH: usize,
            const NONCE_LENGTH: usize,
            const TAG_LENGTH: usize,
            Kem: KEM<KEY_LENGTH>,
            H: XOF,
            E: AEAD_InPlace<KEY_LENGTH, NONCE_LENGTH, TAG_LENGTH>,
        > Display for SealBoxError<KEY_LENGTH, NONCE_LENGTH, TAG_LENGTH, Kem, H, E>
    {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                Self::Kem(e) => write!(f, "KEM error in PKE: {e}"),
                Self::KemEncSerialization(e) => {
                    write!(f, "serialization error for KEM encapsulation: {e}")
                }
                Self::KemPkSerialization(e) => {
                    write!(f, "serialization error for KEM encapsulation key: {e}")
                }
                Self::Xof(e) => write!(f, "XOF error in PKE: {e}"),
                Self::Ae(e) => write!(f, "AE error in PKE: {e}"),
                Self::AeCtxLength(l) => write!(
                    f,
                    "AE ciphertext length error in PKE: {l} given, should be more than {TAG_LENGTH}"
                ),
            }
        }
    }

    impl<
            const KEY_LENGTH: usize,
            const NONCE_LENGTH: usize,
            const TAG_LENGTH: usize,
            Kem: Debug + KEM<KEY_LENGTH>,
            H: Debug + XOF,
            E: Debug + AEAD_InPlace<KEY_LENGTH, NONCE_LENGTH, TAG_LENGTH>,
        > std::error::Error for SealBoxError<KEY_LENGTH, NONCE_LENGTH, TAG_LENGTH, Kem, H, E>
    where
        Kem::Encapsulation: Debug,
        Kem::EncapsulationKey: Debug,
    {
    }
}
