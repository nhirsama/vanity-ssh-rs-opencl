# Changelog

All notable changes to this project are documented in this file.

The format is based on Keep a Changelog and this project follows Semantic Versioning.

## [Unreleased]

### Changed
- Refactored runtime orchestration into `src/app.rs` and reduced `src/main.rs` to a thin CLI entrypoint.
- Aligned CLI with upstream-style pattern matching (`<PATTERN>...`, plain suffix + `/regex/`) and set OpenCL as default backend.
- Added automatic backend fallback: unsupported OpenCL pattern sets (regex/multi-pattern/long suffix) transparently run on CPU.
- Restored optional ntfy notifications via `--ntfy`.
- Added CI checks for formatting, clippy, and tests.
- Updated publish workflow to release/manual trigger model.
- Reworked English/Chinese README and added contributor/security/community documentation.

### Fixed
- Resolved clippy warnings in file IO and keypair batch code.
