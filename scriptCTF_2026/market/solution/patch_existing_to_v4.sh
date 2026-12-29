#!/usr/bin/env bash
set -euo pipefail
export PATH="$HOME/.cargo/bin:$HOME/.local/share/solana/install/active_release/bin:$PATH"
hash -r || true
cat > Cargo.toml <<'TOML'
[package]
name = "solve"
version = "0.1.0"
edition = "2021"
resolver = "2"

[features]
no-entrypoint = []

[dependencies]
solana-program = "=1.18.26"
zeroize = "=1.8.2"

[lib]
crate-type = ["cdylib", "lib"]
TOML
rm -f Cargo.lock
cargo generate-lockfile
cargo build-sbf
ls -lah target/deploy/solve.so
