use crate::{traits::AEAD_InPlace, CryptoCoreError, SymmetricKey};
use aead::{inout::InOutBuf, AeadInOut, Key, KeyInit, Nonce, Tag};
use aes_gcm::{Aes128Gcm as Aes128GcmLib, Aes256Gcm as Aes256GcmLib};
use cosmian_crypto_base::{
    reexport::rand_core::CryptoRng,
    traits::{providers::Aes256GcmProvider, EncryptionScheme, Name, AEAD},
};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Aes256Gcm;

impl Name for Aes256Gcm {}

impl Aes256Gcm {
    pub const KEY_LENGTH: usize = 32;
    pub const TAG_LENGTH: usize = 16;
    pub const NONCE_LENGTH: usize = 12;
}

impl AEAD_InPlace<{ Self::KEY_LENGTH }, { Self::NONCE_LENGTH }, { Self::TAG_LENGTH }>
    for Aes256Gcm
{
    type Error = CryptoCoreError;

    fn encrypt_in_place(
        key: &SymmetricKey<{ Self::KEY_LENGTH }>,
        ptx: &mut [u8],
        nonce: &[u8; Self::NONCE_LENGTH],
        ad: &[u8],
    ) -> Result<[u8; Self::TAG_LENGTH], Self::Error> {
        let key = Key::<Aes256GcmLib>::cast_from_core(key);
        let nonce = Nonce::<Aes256GcmLib>::cast_from_core(nonce);
        let tag = Aes256GcmLib::new(key)
            .encrypt_inout_detached(nonce, ad, InOutBuf::from(ptx))
            .map_err(|e| CryptoCoreError::EncryptionError(e.to_string()))?;
        Ok(tag.into())
    }

    fn decrypt_in_place(
        key: &SymmetricKey<{ Self::KEY_LENGTH }>,
        ctx: &mut [u8],
        nonce: &[u8; Self::NONCE_LENGTH],
        tag: &[u8; Self::TAG_LENGTH],
        ad: &[u8],
    ) -> Result<(), Self::Error> {
        let key = Key::<Aes256GcmLib>::cast_from_core(key);
        let nonce = Nonce::<Aes256GcmLib>::cast_from_core(nonce);
        let tag = Tag::<Aes256GcmLib>::cast_from_core(tag);
        Aes256GcmLib::new(key)
            .decrypt_inout_detached(nonce, ad, InOutBuf::from(ctx), tag)
            .map_err(|e| CryptoCoreError::DecryptionError(e.to_string()))
    }
}

impl Aes256GcmProvider for Aes256Gcm {}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Aes128Gcm;

impl Name for Aes128Gcm {}

impl Aes128Gcm {
    pub const KEY_LENGTH: usize = 16;
    pub const TAG_LENGTH: usize = 16;
    pub const NONCE_LENGTH: usize = 12;
}

impl AEAD_InPlace<{ Self::KEY_LENGTH }, { Self::NONCE_LENGTH }, { Self::TAG_LENGTH }>
    for Aes128Gcm
{
    type Error = CryptoCoreError;

    fn encrypt_in_place(
        key: &SymmetricKey<{ Self::KEY_LENGTH }>,
        ptx: &mut [u8],
        nonce: &[u8; Self::NONCE_LENGTH],
        ad: &[u8],
    ) -> Result<[u8; Self::TAG_LENGTH], Self::Error> {
        let key = Key::<Aes128GcmLib>::cast_from_core(key);
        let nonce = Nonce::<Aes128GcmLib>::cast_from_core(nonce);
        let tag = Aes128GcmLib::new(key)
            .encrypt_inout_detached(nonce, ad, InOutBuf::from(ptx))
            .map_err(|e| CryptoCoreError::EncryptionError(e.to_string()))?;
        Ok(tag.into())
    }

    fn decrypt_in_place(
        key: &SymmetricKey<{ Self::KEY_LENGTH }>,
        ctx: &mut [u8],
        nonce: &[u8; Self::NONCE_LENGTH],
        tag: &[u8; Self::TAG_LENGTH],
        ad: &[u8],
    ) -> Result<(), Self::Error> {
        let key = Key::<Aes128GcmLib>::cast_from_core(key);
        let nonce = Nonce::<Aes128GcmLib>::cast_from_core(nonce);
        let tag = Tag::<Aes128GcmLib>::cast_from_core(tag);
        Aes128GcmLib::new(key)
            .decrypt_inout_detached(nonce, ad, InOutBuf::from(ctx), tag)
            .map_err(|e| CryptoCoreError::DecryptionError(e.to_string()))
    }
}

impl EncryptionScheme for Aes256Gcm {
    type Ek = SymmetricKey<{ Aes256Gcm::KEY_LENGTH }>;

    type Dk = SymmetricKey<{ Aes256Gcm::KEY_LENGTH }>;

    type Ciphertext = Vec<u8>;

    type Error = CryptoCoreError;

    fn keygen(rng: &mut impl CryptoRng) -> Result<(Self::Dk, Self::Ek), Self::Error> {
        let dk = SymmetricKey::new(rng);
        let ek = dk.clone();
        Ok((dk, ek))
    }

    fn encrypt(
        ek: &Self::Ek,
        ad: &[u8],
        ptx: &[u8],
        rng: &mut impl CryptoRng,
    ) -> Result<Self::Ciphertext, Self::Error> {
        let nonce = {
            let mut bytes = [0; { Self::NONCE_LENGTH }];
            rng.fill_bytes(&mut bytes);
            bytes
        };
        <Self as AEAD<{ Self::KEY_LENGTH }, { Self::NONCE_LENGTH }, { Self::TAG_LENGTH }>>::encrypt(
            ek, ptx, &nonce, ad,
        )
    }

    fn decrypt(
        dk: &Self::Dk,
        ad: &[u8],
        ctx: &Self::Ciphertext,
    ) -> Result<cosmian_crypto_base::reexport::zeroize::Zeroizing<Vec<u8>>, Self::Error> {
        <Self as AEAD<{ Self::KEY_LENGTH }, { Self::NONCE_LENGTH }, { Self::TAG_LENGTH }>>::decrypt(
            dk, ctx, ad,
        )
    }
}

impl EncryptionScheme for Aes128Gcm {
    type Ek = SymmetricKey<{ Aes128Gcm::KEY_LENGTH }>;

    type Dk = SymmetricKey<{ Aes128Gcm::KEY_LENGTH }>;

    type Ciphertext = Vec<u8>;

    type Error = CryptoCoreError;

    fn keygen(rng: &mut impl CryptoRng) -> Result<(Self::Dk, Self::Ek), Self::Error> {
        let dk = SymmetricKey::new(rng);
        let ek = dk.clone();
        Ok((dk, ek))
    }

    fn encrypt(
        ek: &Self::Ek,
        ad: &[u8],
        ptx: &[u8],
        rng: &mut impl CryptoRng,
    ) -> Result<Self::Ciphertext, Self::Error> {
        let nonce = {
            let mut bytes = [0; { Self::NONCE_LENGTH }];
            rng.fill_bytes(&mut bytes);
            bytes
        };
        <Self as AEAD<{ Self::KEY_LENGTH }, { Self::NONCE_LENGTH }, { Self::TAG_LENGTH }>>::encrypt(
            ek, ptx, &nonce, ad,
        )
    }

    fn decrypt(
        dk: &Self::Dk,
        ad: &[u8],
        ctx: &Self::Ciphertext,
    ) -> Result<cosmian_crypto_base::reexport::zeroize::Zeroizing<Vec<u8>>, Self::Error> {
        <Self as AEAD<{ Self::KEY_LENGTH }, { Self::NONCE_LENGTH }, { Self::TAG_LENGTH }>>::decrypt(
            dk, ctx, ad,
        )
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        symmetric_crypto::{nonce::Nonce, Aes128Gcm, Aes256Gcm},
        traits::{Sampling, AEAD},
        CryptoCoreError, CsRng, SymmetricKey,
    };
    use cosmian_crypto_base::traits::tests::test_ciphertext;
    use std::collections::HashSet;

    fn test_aes_gcm<
        const KEY_LENGTH: usize,
        AesGcm: AEAD<KEY_LENGTH, { Aes256Gcm::NONCE_LENGTH }, { Aes256Gcm::TAG_LENGTH }>,
    >() {
        let message = b"my secret message";
        let additional_data = b"public tag";
        let mut rng = CsRng::from_entropy().unwrap();
        let secret_key = SymmetricKey::new(&mut rng);
        let nonce = Nonce::random(&mut rng);
        let ciphertext = AesGcm::encrypt(&secret_key, message, &nonce, additional_data).unwrap();
        let plaintext = AesGcm::decrypt(&secret_key, &ciphertext, additional_data).unwrap();
        assert_eq!(&*plaintext, &message, "Decryption failed");
    }

    #[test]
    fn test_aes128_gcm() {
        test_aes_gcm::<{ Aes128Gcm::KEY_LENGTH }, Aes128Gcm>();
    }

    #[test]
    fn test_aes256_gcm() {
        test_aes_gcm::<{ Aes256Gcm::KEY_LENGTH }, Aes256Gcm>();
    }

    #[test]
    fn test_aesgcm_ciphertext() {
        let msg = HashSet::<String>::from_iter(["my secret message".to_string()]);
        test_ciphertext::<Aes256Gcm, _, CryptoCoreError>(&msg);
        test_ciphertext::<Aes128Gcm, _, CryptoCoreError>(&msg);
    }
}
