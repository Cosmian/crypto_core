use cosmian_crypto_base::traits::asymmetric::{
    benches::{bench_kem, bench_nike, bench_signature},
    cyclic_group_to_kem::GenericKem,
};
use cosmian_crypto_core::kdf::Kdf256;
use cosmian_rust_curve25519_provider::{Ed25519, R25519};
use criterion::{criterion_group, criterion_main, Criterion};

fn bench_curve25519(c: &mut Criterion) {
    bench_nike::<R25519>("Dalek R25519 NIKE", c);
    bench_kem::<
        { R25519::R25519_KEY_LENGTH },
        GenericKem<{ R25519::R25519_KEY_LENGTH }, R25519, Kdf256>,
    >("Dalek R25519 KEM", c);
    bench_signature::<Ed25519>("Dalek Ed25519", c);
}

criterion_group!(
    name = curve25519;
    config = Criterion::default().sample_size(5000);
    targets = bench_curve25519
);

criterion_main!(curve25519);
