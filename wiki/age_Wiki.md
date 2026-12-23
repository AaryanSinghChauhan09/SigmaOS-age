# SigmaOS-age Component Wiki

Provides age encryption functionality for file and data encryption, including key generation, encryption, decryption, and recipient management

## Component contract

- **Provides:** `sigmaos-age`
- **Maturity:** Implemented
- **Language:** rust

## Engineering principles

SigmaOS components follow fleet-wide rules: single responsibility,
fail-fast errors, secure defaults, SOLID/GRASP, DRY/KISS/YAGNI,
AAA + FIRST testing, SigmaOS identity only, GPL-3.0-or-later, and
`#![forbid(unsafe_code)]` outside kernel/driver modules.

## Development & verification

- Run the build/test/lint gates documented in `AGENTS.md` and `README.md`
  before committing (e.g. `cargo build`, `cargo test`,
  `cargo clippy -- -D warnings`, `cargo fmt --check` for Rust crates).
- Agents must read `.agents/skills/sigmaos-age-maintenance/SKILL.md` before changing code, tests, manifests, or docs.

## Debian-Track Readiness (Debian/Mint-style stability)

`sigmaos-age` provides age encryption used by Debian-track secret management:

- [ ] Signed `.deb` publish into `trixie-sigmaos` via `SigmaOS-pkgs-deb/scripts/publish-deb.sh` (maintainer GPG key `SIGMAOS_DEB_SIGN_KEY` from CI secrets).
- [ ] Repo served over HTTPS at `SIGMAOS_DEB_REPO_URL`; referenced when building the Debian live image.
- [ ] Installed-system verification on clean trixie: `apt install sigmaos-age`; `piuparts` install/upgrade and `autopkgtest` smoke green in CI.
- [ ] age encryption output is interoperable with Debian `age` tool (key format, encryption/decryption round-trip, exit codes).

## Maintenance & R&D (Debian-like stability)

- Track Debian `age` stable releases and backport safe encryption semantics compatible with SigmaOS identity.
- Maintain a compatibility matrix: every age command/flag vs. Debian reference behavior, with exit-code fidelity notes.
- Regression watch: run age tests on every Debian point release in CI; record results in `wiki/Regression-matrix.md`.
- Research: reproducible encrypted-output fixtures for deterministic secret-management testing.

## See Also

- [Home](Home.md)
- [SigmaOS connector](https://github.com/AaryanSinghChauhan09/SigmaOS) — fleet registry and hub

---

*This page summarizes registry metadata; implementation status is established from the component repository's source, CI, and release evidence.*
