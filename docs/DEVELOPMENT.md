# Development Guide

## Prerequisites

- Rust stable (`rustup default stable`)
- Optional: OpenCL runtime and GPU drivers for `--backend opencl`

## Common Commands

```bash
cargo check
cargo test --all-targets --all-features
cargo fmt --all
cargo clippy --all-targets --all-features -- -D warnings
```

## Running Locally

CPU backend:

```bash
cargo run -- nhir --backend cpu --threads 4
```

OpenCL backend:

```bash
cargo run -- nhir
```

## Benchmarking

```bash
cargo bench --bench key_generation
cargo bench --bench key_generation_sweep
```

## Output Validation

Use the helper script:

```bash
scripts/check_keypair_valid.sh out/<private_key_filename>
```

Or manually:

```bash
ssh-keygen -y -f out/<private_key_filename>
diff -b out/<private_key_filename>.pub -
```

## Release Process

1. Update `CHANGELOG.md`.
2. Bump version in `Cargo.toml`.
3. Create and publish a GitHub release.
4. Trigger `.github/workflows/publish.yml` via release event or manually.
