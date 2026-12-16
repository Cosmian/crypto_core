# Changelog

All notable changes to this crate will be documented in this file.

## [Unreleased]

### 🐛 Bug Fixes

- `P256Scalar::random` now draws from the given RNG (48 bytes reduced modulo the group order) instead of ignoring it and calling OpenSSL `EcKey::generate`.

## [1.0.0] - 2026-02-13

### 🚀 Features

- Initial OpenSSL-backed provider for CryptoCore traits.
- Add the `FFIMonad` abstraction for fallible FFI arithmetic.
- Add a dedicated `MonadicKEM` implementation to encapsulate/decapsulate while managing OpenSSL error states.

### ⚙️ Miscellaneous Tasks

- Add this crate changelog.
