# Changelog

All notable changes to this repository are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- `CONTRIBUTING.md`, issue forms (`.github/ISSUE_TEMPLATE/`) and this changelog. These files are not part
  of the sealed publication package listed in `MANIFEST.sha256.tsv`.

### Changed

- Documentation, comments and messages tidied: run instructions reworded for any reader, references to
  internal planning files removed or explained, and the v3 review rounds described as internal rather than
  independent. File hashes refreshed. No change to the protocol, circuits, keys or recorded results.

## [4.0.0] - 2026-10-10

### Added

- PQ-ID v4 publication package: the v4 credential protocol, its v2/v3 comparison implementations, Circom
  circuits, EVM registries, security tests, measurement harnesses and supplementary experiments.
  Validate with `make docker` (pinned Linux environment) or `bash artifact/rebuild.sh`.

[Unreleased]: https://github.com/Kushal-Sachdeva78/PQ-Identity-Prototype-v4/compare/v4.0.0...HEAD
[4.0.0]: https://github.com/Kushal-Sachdeva78/PQ-Identity-Prototype-v4/releases/tag/v4.0.0
