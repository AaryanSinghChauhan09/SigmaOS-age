# Changelog

## Unreleased

### Added

- Implement age-compatible encryption CLI and SIGAGE01 wire format (2026-12-07, `a62edcd`)
- Implement real X25519 + ChaCha20-Poly1305 encryption (2026-12-07, `458b390`)

### Fixed

- satisfy clippy needless_bool in delete_encrypted_file (2026-12-15, `18e7568`)
- duration_since(UNIX_EPOCH).unwrap() -> unwrap_or_default (pre-epoch clock safety) (2026-12-08, `da51062`)

### Changed

- derive Default, use array in test (clippy -D warnings clean) (2026-12-07, `934d973`)
- remove committed wiki.git bare clones (wiki lives on GitHub) (2026-11-21, `fb7c009`)
