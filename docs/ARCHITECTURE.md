# Architecture

## Overview

The project is a single Rust crate with:
- A reusable library API (`src/lib.rs`)
- A CLI binary entrypoint (`src/main.rs`)

Runtime flow:
1. Parse CLI arguments (`cli`)
2. Build pattern set (plain suffix and `/regex/`) (`core::pattern`)
3. Execute search with CPU (`worker`) or OpenCL GPU (`gpu`)
4. Persist keypair to disk (`core::file_io`)

## Module Layout

- `src/app.rs`: Top-level runtime orchestration and backend selection.
- `src/cli/`: CLI argument definitions (clap).
- `src/core/`:
  - `keypair.rs`: Key generation and batch search primitives.
  - `pattern.rs`: Pattern parsing, full-payload matching, and fast-suffix matcher.
  - `file_io.rs`: SSH key serialization and output file writing.
- `src/worker/`: CPU worker thread loop and messages.
- `src/gpu/opencl.rs`: OpenCL device discovery and kernel dispatch.
- `src/gpu/kernels/`: OpenCL kernel source fragments.

## Design Notes

- CPU path supports source-style patterns (plain suffix + `/regex/` + multi-pattern).
- OpenCL fast path currently accelerates one short base64 suffix (1..=6) and falls back to CPU for unsupported pattern sets.
- Output files are written to `out/` with secure permissions on Unix systems.

## Public API

- `vanity_ssh_rs::run(args)` executes the same flow used by the binary.
- `vanity_ssh_rs::AppError` exposes error classification and exit codes.
