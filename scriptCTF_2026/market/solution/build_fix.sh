#!/usr/bin/env bash
set -euo pipefail
export PATH="$HOME/.cargo/bin:$HOME/.local/share/solana/install/active_release/bin:$PATH"
hash -r || true
which cargo
cargo --version
cargo build-sbf --version || true
rm -f Cargo.lock
cargo generate-lockfile
cargo build-sbf
ls -lah target/deploy/solve.so
