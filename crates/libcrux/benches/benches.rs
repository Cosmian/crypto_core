use cosmian_crypto_base::traits::{
    asymmetric::{benches::bench_kem, KEM},
    symmetric::{benches::bench_hash, HASH},
};
use cosmian_libcrux_provider::{
    hash::{Sha256, Sha3_256, Sha3_512, Sha512},
    mlkem::{mlkem1024::MlKem1024, mlkem512::MlKem512, mlkem768::MlKem768},
};
use criterion::{criterion_group, criterion_main, Criterion};

fn bench_sha3(c: &mut Criterion) {
    bench_hash::<{ Sha3_256::LENGTH }, Sha3_256>("Libcrux SHA3-256", c);
    bench_hash::<{ Sha3_512::LENGTH }, Sha3_512>("Libcrux SHA3-512", c);
}

fn bench_sha2(c: &mut Criterion) {
    bench_hash::<{ Sha256::LENGTH }, Sha256>("Libcrux SHA256", c);
    bench_hash::<{ Sha512::LENGTH }, Sha512>("Libcrux SHA512", c);
}

fn bench_mlkem(c: &mut Criterion) {
    bench_kem::<{ MlKem512::KEY_LENGTH }, MlKem512>("Libcrux ML-KEM-512", c);
    bench_kem::<{ MlKem768::KEY_LENGTH }, MlKem768>("Libcrux ML-KEM-768", c);
    bench_kem::<{ MlKem1024::KEY_LENGTH }, MlKem1024>("Libcrux ML-KEM-1024", c);
}

criterion_group!(
    name = hash;
    config = Criterion::default().sample_size(5000);
    targets = bench_sha2, bench_sha3
);

criterion_group!(
    name = mlkem;
    config = Criterion::default().sample_size(5000);
    targets = bench_mlkem
);

criterion_main!(mlkem, hash);
