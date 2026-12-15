macro_rules! make_mlkem {
    ($module:tt, $mlkem:ident,
     ($enc:ident, $ctx:ident, $enc_size:tt, $enc_name:tt),
     ($ek:ident, $pk:ident, $ek_size:tt, $ek_name:tt),
     ($dk:ident, $sk:ident, $dk_size:tt, $dk_name:tt)) => {
        pub mod $module {

            use crate::error::Error;
            use core::ops::{Deref, IndexMut};
            use cosmian_crypto_base::{
                bytes_ser_de::{Deserializer, Serializable, Serializer},
                reexport::{
                    rand_core::CryptoRng,
                    zeroize::{Zeroize, ZeroizeOnDrop},
                },
                traits::{
                    asymmetric::{SeedableKEM, KEM},
                    Name,
                },
                Secret, SymmetricKey,
            };
            use libcrux_ml_kem::$module;
            use std::pin::Pin;

            #[derive(Clone)]
            pub struct $enc($module::$ctx);

            impl std::fmt::Debug for $enc {
                fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    write!(f, $enc_name)
                }
            }

            impl PartialEq for $enc {
                fn eq(&self, other: &Self) -> bool {
                    self.0.as_slice() == other.0.as_slice()
                }
            }

            impl Eq for $enc {}

            impl $enc {
                pub const LENGTH: usize = $enc_size;
            }

            impl Serializable for $enc {
                type Error = Error;

                fn length(&self) -> usize {
                    Self::LENGTH
                }

                fn write(&self, ser: &mut Serializer) -> Result<usize, Self::Error> {
                    ser.write_array(self.0.as_slice()).map_err(Error::from)
                }

                fn read(de: &mut Deserializer) -> Result<Self, Self::Error> {
                    Ok(Self($module::$ctx::from(
                        de.read_array::<{ Self::LENGTH }>()?,
                    )))
                }
            }

            #[derive(Clone)]
            pub struct $ek(Pin<Box<$module::$pk>>);

            impl std::fmt::Debug for $ek {
                fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    write!(f, $ek_name)
                }
            }

            impl PartialEq for $ek {
                fn eq(&self, other: &Self) -> bool {
                    self.0.as_slice() == other.0.as_slice()
                }
            }

            impl Eq for $ek {}

            impl $ek {
                pub const LENGTH: usize = $ek_size;
            }

            impl Serializable for $ek {
                type Error = Error;

                fn length(&self) -> usize {
                    Self::LENGTH
                }

                fn write(&self, ser: &mut Serializer) -> Result<usize, Self::Error> {
                    ser.write_array(self.0.as_slice()).map_err(Error::from)
                }

                fn read(de: &mut Deserializer) -> Result<Self, Self::Error> {
                    let ek = $module::$pk::from(de.read_array::<{ Self::LENGTH }>()?);
                    if $module::validate_public_key(&ek) {
                        Ok(Self(Box::pin(ek)))
                    } else {
                        Err(Error::Deserialization(
                            "invalid encapsulation key bytes".to_string(),
                        ))
                    }
                }
            }

            #[derive(Clone)]
            pub struct $dk(Pin<Box<$module::$sk>>);

            impl std::fmt::Debug for $dk {
                fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    write!(f, $dk_name)
                }
            }

            impl $dk {
                pub const LENGTH: usize = $dk_size;
            }

            impl Drop for $dk {
                fn drop(&mut self) {
                    self.0.index_mut(..Self::LENGTH).zeroize();
                }
            }

            impl ZeroizeOnDrop for $dk {}

            impl Serializable for $dk {
                type Error = Error;

                fn length(&self) -> usize {
                    Self::LENGTH
                }

                fn write(&self, ser: &mut Serializer) -> Result<usize, Self::Error> {
                    ser.write_array(self.0.as_slice()).map_err(Error::from)
                }

                fn read(de: &mut Deserializer) -> Result<Self, Self::Error> {
                    let mut bytes = de.read_array::<{ Self::LENGTH }>()?;
                    let dk = $module::$sk::from(&bytes);
                    bytes.zeroize();
                    Ok(Self(Box::pin(dk)))
                }
            }

            #[derive(Debug, Clone, Copy, PartialEq, Eq)]
            pub struct $mlkem;

            impl Name for $mlkem {}

            impl KEM<32> for $mlkem {
                type Encapsulation = $enc;

                type EncapsulationKey = $ek;

                type DecapsulationKey = $dk;

                type Error = Error;

                fn keygen(
                    rng: &mut impl CryptoRng,
                ) -> Result<(Self::DecapsulationKey, Self::EncapsulationKey), Self::Error> {
                    let mut randomness = [0; libcrux_ml_kem::KEY_GENERATION_SEED_SIZE];
                    rng.fill_bytes(&mut randomness);
                    let (dk, ek) = $module::generate_key_pair(randomness).into_parts();
                    Ok(($dk(Box::pin(dk)), $ek(Box::pin(ek))))
                }

                fn enc(
                    ek: &Self::EncapsulationKey,
                    rng: &mut impl CryptoRng,
                ) -> Result<(SymmetricKey<32>, Self::Encapsulation), Self::Error> {
                    let mut randomness = [0; libcrux_ml_kem::SHARED_SECRET_SIZE];
                    rng.fill_bytes(&mut randomness);
                    let (enc, mut ss) = $module::encapsulate(&ek.0, randomness);
                    Ok((Secret::from_unprotected_bytes(&mut ss).into(), $enc(enc)))
                }

                fn dec(
                    dk: &Self::DecapsulationKey,
                    enc: &Self::Encapsulation,
                ) -> Result<SymmetricKey<32>, Self::Error> {
                    let mut ss = $module::decapsulate(&dk.0, &enc.0);
                    Ok(Secret::from_unprotected_bytes(&mut ss).into())
                }
            }

            impl SeedableKEM<{ libcrux_ml_kem::KEY_GENERATION_SEED_SIZE }, 32> for $mlkem {
                fn keygen_from_seed(
                    seed: &Secret<{ libcrux_ml_kem::KEY_GENERATION_SEED_SIZE }>,
                ) -> Result<(Self::DecapsulationKey, Self::EncapsulationKey), Self::Error> {
                    let (dk, ek) = $module::generate_key_pair(*seed.deref()).into_parts();
                    Ok(($dk(Box::pin(dk)), $ek(Box::pin(ek))))
                }
            }
        }
    };
}

make_mlkem!(
    mlkem512,
    MlKem512,
    (
        MlKem512Encapsulation,
        MlKem512Ciphertext,
        768,
        "ML-KEM 512 encapsulation"
    ),
    (
        MlKem512EncapsulationKey,
        MlKem512PublicKey,
        800,
        "ML-KEM 512 encapsulation key"
    ),
    (
        MlKem512DecapsulationKey,
        MlKem512PrivateKey,
        1632,
        "ML-KEM 512 decapsulation key"
    )
);

make_mlkem!(
    mlkem768,
    MlKem768,
    (
        MlKem768Encapsulation,
        MlKem768Ciphertext,
        1088,
        "ML-KEM 768 encapsulation"
    ),
    (
        MlKem768EncapsulationKey,
        MlKem768PublicKey,
        1184,
        "ML-KEM 768 encapsulation key"
    ),
    (
        MlKem768DecapsulationKey,
        MlKem768PrivateKey,
        2400,
        "ML-KEM 768 decapsulation key"
    )
);

make_mlkem!(
    mlkem1024,
    MlKem1024,
    (
        MlKem1024Encapsulation,
        MlKem1024Ciphertext,
        1568,
        "ML-KEM 1024 encapsulation"
    ),
    (
        MlKem1024EncapsulationKey,
        MlKem1024PublicKey,
        1568,
        "ML-KEM 1024 encapsulation key"
    ),
    (
        MlKem1024DecapsulationKey,
        MlKem1024PrivateKey,
        3168,
        "ML-KEM 1024 decapsulation key"
    )
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::Error;
    use cosmian_crypto_base::traits::{
        asymmetric::{
            kem_to_pke::{GenericPKE, PkeError},
            KEM,
        },
        symmetric::AEAD,
        tests::{test_ciphertext, test_kem},
    };
    use cosmian_crypto_core::Aes256Gcm;
    use std::collections::HashSet;

    #[test]
    fn test_mlkem() {
        test_kem::<32, mlkem512::MlKem512>();
        test_kem::<32, mlkem768::MlKem768>();
        test_kem::<32, mlkem1024::MlKem1024>();
    }

    impl<
            const KEY_LENGTH: usize,
            const NONCE_LENGTH: usize,
            const TAG_LENGTH: usize,
            Kem: KEM<KEY_LENGTH>,
            Ae: AEAD<KEY_LENGTH, NONCE_LENGTH, TAG_LENGTH>,
        > From<PkeError<KEY_LENGTH, NONCE_LENGTH, TAG_LENGTH, Kem, Ae>> for Error
    {
        fn from(value: PkeError<KEY_LENGTH, NONCE_LENGTH, TAG_LENGTH, Kem, Ae>) -> Self {
            Self::Other(value.to_string())
        }
    }

    #[test]
    fn test_mlkem_as_pke_ciphertext() {
        let msg = HashSet::<String>::from_iter(["my secret message".to_string()]);
        test_ciphertext::<
            GenericPKE<
                { Aes256Gcm::KEY_LENGTH },
                { Aes256Gcm::NONCE_LENGTH },
                { Aes256Gcm::TAG_LENGTH },
                mlkem512::MlKem512,
                Aes256Gcm,
            >,
            _,
            Error,
        >(&msg);
    }
}
