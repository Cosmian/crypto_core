use cosmian_crypto_base::{
    bytes_ser_de::{Deserializer, Serializable, Serializer},
    reexport::{
        rand_core::CryptoRngCore,
        zeroize::{Zeroize, ZeroizeOnDrop},
    },
    traits::SignatureScheme,
    Error,
};
use ed25519_dalek::{Signer, Verifier};
use std::pin::Pin;

pub struct SigningKey(Pin<Box<ed25519_dalek::SigningKey>>);

impl Serializable for SigningKey {
    type Error = Error;

    fn length(&self) -> usize {
        ed25519_dalek::SECRET_KEY_LENGTH
    }

    fn write(&self, ser: &mut Serializer) -> Result<usize, Self::Error> {
        ser.write(self.0.as_bytes())
    }

    fn read(de: &mut Deserializer) -> Result<Self, Self::Error> {
        let mut bytes = de.read()?;
        let sk = ed25519_dalek::SigningKey::from_bytes(&bytes);
        bytes.zeroize();
        Ok(Self(Box::pin(sk)))
    }
}

impl ZeroizeOnDrop for SigningKey {}

#[derive(Debug, PartialEq, Eq)]
pub struct VerifyingKey(ed25519_dalek::VerifyingKey);

impl Serializable for VerifyingKey {
    type Error = Error;

    fn length(&self) -> usize {
        ed25519_dalek::PUBLIC_KEY_LENGTH
    }

    fn write(&self, ser: &mut Serializer) -> Result<usize, Self::Error> {
        ser.write(self.0.as_bytes())
    }

    fn read(de: &mut Deserializer) -> Result<Self, Self::Error> {
        ed25519_dalek::VerifyingKey::from_bytes(&de.read()?)
            .map(Self)
            .map_err(|e| Error::GenericDeserializationError(e.to_string()))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Signature(ed25519_dalek::Signature);

impl Serializable for Signature {
    type Error = Error;

    fn length(&self) -> usize {
        ed25519_dalek::Signature::BYTE_SIZE
    }

    fn write(&self, ser: &mut Serializer) -> Result<usize, Self::Error> {
        ser.write(&self.0.to_bytes())
    }

    fn read(de: &mut Deserializer) -> Result<Self, Self::Error> {
        let bytes = de.read()?;
        Ok(Self(ed25519_dalek::Signature::from_bytes(&bytes)))
    }
}

pub struct Ed25519;

impl SignatureScheme for Ed25519 {
    type Signature = Signature;
    type VerifyingKey = VerifyingKey;
    type SigningKey = SigningKey;
    type Error = Error;

    fn keygen(
        rng: &mut impl cosmian_crypto_base::reexport::rand_core::CryptoRngCore,
    ) -> Result<(Self::SigningKey, Self::VerifyingKey), Self::Error> {
        let mut secret = [0; ed25519_dalek::SECRET_KEY_LENGTH];
        rng.fill_bytes(&mut secret);
        let sk = ed25519_dalek::SigningKey::from_bytes(&secret);
        secret.zeroize();
        let vk = sk.verifying_key();
        Ok((SigningKey(Box::pin(sk)), VerifyingKey(vk)))
    }

    fn sign(
        sk: &Self::SigningKey,
        msg: &[u8],
        _rng: &mut impl CryptoRngCore,
    ) -> Result<Self::Signature, Self::Error> {
        Ok(Signature(sk.0.sign(msg)))
    }

    fn verify(
        vk: &Self::VerifyingKey,
        msg: &[u8],
        sig: &Self::Signature,
    ) -> Result<(), Self::Error> {
        vk.0.verify(msg, &sig.0)
            .map_err(|e| Error::InvalidInput(e.to_string()))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cosmian_crypto_base::{
        reexport::rand_core::{RngCore, SeedableRng},
        traits::Seal,
        CsRng,
    };

    #[test]
    fn test_ed25519_signature() {
        let mut rng = CsRng::from_entropy();
        let (sk, vk) = Ed25519::keygen(&mut rng).unwrap();
        let msg = {
            let mut msg = vec![0; 73];
            rng.fill_bytes(&mut msg);
            msg
        };
        let seal = Seal::<Ed25519, Vec<u8>>::new::<Error>(&sk, &msg, &mut rng).unwrap();
        let msg_ = seal.open::<Error>(&vk).unwrap();
        assert_eq!(msg, msg_);
    }
}
