# vanity-ssh-rs

Generate Ed25519 SSH key pairs whose public key payload matches user-defined patterns.

This repository is an OpenCL-focused fork/modification of the upstream project:
`https://github.com/mogottsch/vanity-ssh-rs`.

中文文档： [README.zh-CN.md](README.zh-CN.md)

`vanity-ssh-rs` supports:
- Source-project style pattern input: multiple plain suffixes and `/regex/`
- OpenCL-first search by default with automatic fallback to CPU
- Deterministic key file output in `out/` with secure permissions on Unix

![screenshot](screenshot.png)

## Installation

```bash
cargo install vanity-ssh-rs
```

Or build from source:

```bash
cargo build --release
```

## Quick Start

Find a key ending with `nhir` (OpenCL by default):

```bash
vanity-ssh-rs nhir
```

Match any of multiple suffixes:

```bash
vanity-ssh-rs nhir yee woo
```

Use a regex pattern:

```bash
vanity-ssh-rs "/(?i)nhir$/"
```

Force CPU backend:

```bash
vanity-ssh-rs nhir --backend cpu --threads 8
```

Generated files are written to `out/`:
- `out/pattern_<normalized_pattern>_<unix_ts>`
- `out/pattern_<normalized_pattern>_<unix_ts>.pub`

## CLI

```text
Usage: vanity-ssh-rs [OPTIONS] <PATTERN>...

Options:
  -t, --threads <THREADS>  Number of CPU worker threads
      --ntfy <NTFY>        Send notification to ntfy.sh topic
      --backend <BACKEND>  cpu | opencl (default: opencl)
  -h, --help
  -V, --version
```

`PATTERN` behavior:
- Plain text: suffix match against public key payload
- `/regex/`: regex match against public key payload
- Multiple patterns: any pattern match is accepted

## OpenCL Tuning

The OpenCL backend can be tuned with environment variables:

- `VANITY_OPENCL_BATCH` (default: `1048576`, minimum: `131072`)
- `VANITY_OPENCL_KEYS_PER_THREAD` (default: `4`, must be > `0`)
- `VANITY_OPENCL_LWS` (optional local work size, must divide global size)

Example:

```bash
VANITY_OPENCL_BATCH=2097152 VANITY_OPENCL_KEYS_PER_THREAD=8 vanity-ssh-rs nhir
```

OpenCL fast path note:
- Current GPU kernel accelerates exactly one plain base64 suffix with length `1..=6`.
- For regex/multi-pattern/long-suffix searches, the app automatically falls back to CPU while keeping source-style pattern semantics.

## Development

```bash
cargo fmt --all
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets --all-features
```

See [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Security Notes

- Protect generated private keys. Do not commit `out/` to git.
- Validate generated keys before production use (`ssh-keygen -y -f <private_key>`).
- Use a trusted environment when generating long-lived credentials.

See [SECURITY.md](SECURITY.md) for reporting and policy.

## Contributing

Contributions are welcome. Start with [CONTRIBUTING.md](CONTRIBUTING.md).
