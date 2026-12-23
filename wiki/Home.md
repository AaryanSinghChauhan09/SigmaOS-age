# SigmaOS-age

Provides age encryption functionality for file and data encryption, including key generation, encryption, decryption, and recipient management.

## Overview

`SigmaOS-age` — Provides age encryption functionality for file and data encryption, including key generation, encryption, decryption, and recipient management. It follows the fleet-wide
engineering principles: single responsibility, fail-fast errors, secure
defaults, AAA-tested code, and SigmaOS identity only.

## Component Contract

See `COMPONENT.toml` for the machine-readable contract (`provides`,
`depends_on`, maturity). See `AGENTS.md` for agent/contributor rules.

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

- [SigmaOS](https://github.com/AaryanSinghChauhan09/SigmaOS) — fleet connector and registry
