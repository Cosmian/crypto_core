#![cfg(feature = "default")]
use cosmian_crypto_core::{blake2b, blake2s, kdf128, kdf256, reexport::rand_core::Rng, CsRng};
use criterion::{criterion_group, criterion_main, Criterion};

/// Bench the generation of a cryptographic RNG.
///
/// *WARNING*: the generation of a RNG is slower on an idle computer since the
/// OS needs to gather enough entropy.
fn bench_rng_generation(c: &mut Criterion) {
    c.bench_function("generation of a cryptographic RNG", |b| {
        b.iter(CsRng::from_entropy);
    });
}

fn bench_kdf(c: &mut Criterion) {
    let mut rng = CsRng::from_entropy().unwrap();
    let mut ikm_32 = [0; 32];
    rng.fill_bytes(&mut ikm_32);
    let mut ikm_64 = [0; 64];
    rng.fill_bytes(&mut ikm_64);
    c.bench_function(
        "Hashers: KDF 128bit derivation of a 32-byte IKM into a 16-bytes key",
        |b| {
            b.iter(|| {
                let mut res = [0; 16];
                kdf128!(&mut res, &ikm_32, b"KDF derivation");
                res
            });
        },
    );
    c.bench_function(
        "Hashers: KDF 256bit derivation of a 64-byte IKM into a 32-bytes key",
        |b| {
            b.iter(|| {
                let mut res = [0; 32];
                kdf256!(&mut res, &ikm_64, b"KDF derivation");
                res
            });
        },
    );
}

fn bench_blake2(c: &mut Criterion) {
    let mut rng = CsRng::from_entropy().unwrap();
    let mut ikm_32 = [0; 32];
    rng.fill_bytes(&mut ikm_32);
    let mut ikm_64 = [0; 64];
    rng.fill_bytes(&mut ikm_64);
    c.bench_function(
        "Hashers: Blake2s 256 derivation of a 32-byte IKM into a 16-bytes key",
        |b| {
            b.iter(|| {
                let mut res = [0; 16];
                blake2s!(res, &ikm_32, b"Blake2 derivation").unwrap();
                res
            });
        },
    );
    c.bench_function(
        "Hashers: Blake2b 512 derivation of a 64-byte IKM into a 32-bytes key",
        |b| {
            b.iter(|| {
                let mut res = [0; 32];
                blake2b!(res, &ikm_64, b"Blake2 derivation").unwrap();
                res
            });
        },
    );
}

criterion_group!(
    name = cs_rng;
    config = Criterion::default().sample_size(5000);
    targets = bench_rng_generation
);

criterion_group!(
    name = hashers;
    config = Criterion::default().sample_size(5000);
    targets = bench_kdf, bench_blake2
);

criterion_main!(cs_rng, hashers);
