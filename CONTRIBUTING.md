# Contributing

Thanks for contributing to `vanity-ssh-rs`.

## Development Setup

1. Install stable Rust via `rustup`.
2. Clone the repository.
3. Run:

```bash
cargo test
```

## Local Quality Checks

Before opening a PR, run:

```bash
cargo fmt --all
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets --all-features
```

## Scope and Design

- Keep CLI behavior backwards-compatible unless the PR clearly documents a breaking change.
- Prefer small, focused commits and PRs.
- Include tests for behavior changes and bug fixes.
- Keep OpenCL and CPU code paths functionally consistent.

## Pull Request Checklist

- [ ] Code is formatted.
- [ ] Lints pass with `-D warnings`.
- [ ] Tests pass.
- [ ] README/docs updated when behavior changes.
- [ ] Changelog entry added for user-facing changes.

## Benchmarks (Optional but encouraged for performance changes)

```bash
cargo bench --bench key_generation
cargo bench --bench key_generation_sweep
```

## Reporting Security Issues

Please follow [SECURITY.md](SECURITY.md) instead of opening a public issue.
