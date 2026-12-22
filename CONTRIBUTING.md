# Contributing to XPlanFlow CLI

Thank you for your interest in contributing to `xplan-cli` ([xplanflow.com](https://xplanflow.com)).

## Prerequisites

- Rust toolchain `1.89` or newer (`rustup show`)
- `rustfmt` and `clippy` components installed (`rustup component add rustfmt clippy`)

## Workspace Layout

The Cargo workspace contains six crates:

- `crates/xplanner-domain`: Core domain models, RBAC/S4 policy types, and validation rules.
- `crates/xplanner-blob`: Local filesystem and S3-compatible object storage backends (no DB BLOB storage).
- `crates/xplanner-storage`: SQLite storage layer and schema migrations (`migrations/sqlite/`).
- `crates/xplanner-service`: Application services, auth, PAT scoping, and ACID mutation orchestration.
- `crates/xplanner-api`: Axum HTTP v2 API router (zero embedded frontend `dist/`).
- `crates/xplanner-cli`: Native `xplan` binary (Client CLI and Self-Hosted Server Ops).

## Local Build and Verification

Run all quality gates before opening a pull request:

```sh
# 1. Check formatting
cargo fmt --all -- --check

# 2. Run Clippy with workspace pedantic lints treated as errors
cargo clippy --workspace --all-targets -- -D warnings

# 3. Run the full workspace test suite
cargo test --workspace

# 4. Verify CLI version and self-discovery output
cargo run --bin xplan -- --version
cargo run --bin xplan -- commands -q
```

If you modify `install.sh`, also verify POSIX syntax and dry-run resolution:

```sh
sh -n install.sh
XPLAN_VERSION=v0.3.0 sh install.sh --dry-run
```

## Coding Standards and Architectural Boundaries

- **No Panics in Production Paths**: Workspace Clippy lints forbid `.unwrap()`, `.expect()`, `panic_in_result_fn`, `dbg!()`, `todo!()`, and `unimplemented!()` in production code. Propagate explicit `Result` errors instead.
- **No Frontend `dist/` Embedding**: Never embed or serve frontend build artifacts from this repository (`embedsFrontendDist` must remain `false`).
- **No Plaintext Secrets**: Never persist `xp_pat_` tokens to disk outside the OS keyring, and never commit real credentials, internal hostnames, or local developer paths.
- **SQL Migration Hygiene**: Keep migrations portable between SQLite and PostgreSQL conventions, and document every table and column with purpose, constraints, and concrete example values.
- **English Public Documentation**: Keep root documentation (`README.md`, `SECURITY.md`, `CONTRIBUTING.md`, `llms.txt`), `skills/xplan-cli/SKILL.md`, and release notes in clear English.

## Pull Requests and Licensing

1. Fork the repository and create a topic branch from `main`.
2. Keep pull requests focused with clear commit messages and tests covering new behavior or bug fixes.
3. Ensure CI passes with zero Clippy warnings and zero test failures.

By submitting a contribution to this repository, you agree that your contribution is licensed under the **Apache License, Version 2.0** ([LICENSE-APACHE](LICENSE-APACHE)).
