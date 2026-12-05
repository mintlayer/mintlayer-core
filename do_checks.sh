#!/bin/bash

set -e

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)

PYTHON=$(which python || which python3)

cd "$SCRIPT_DIR"

# RUSTSEC-2026-0620 guard: the curve25519-dalek AVX-512 backend (incorrect scalar
# multiplication on attacker-chosen points) is ignored in deny.toml on the grounds that no
# build configuration activates it. Enforce that justification: target-specific codegen
# flags would silently re-enable the vulnerable backend.
if printf '%s %s' "${RUSTFLAGS:-}" "${CARGO_ENCODED_RUSTFLAGS:-}" | grep -Eq 'target-cpu=native|target-feature=[^ ]*avx512'; then
    echo "ERROR: RUSTFLAGS enable target-specific codegen; RUSTSEC-2026-0620 (curve25519-dalek AVX-512) is ignored in deny.toml and must not be combined with such flags" >&2
    exit 1
fi
# The ignore above also assumes a stable toolchain: the vulnerable backend is
# only reachable through the nightly-only `unstable_avx512` cfg.
if cargo -vV 2>/dev/null | grep -Eq 'release: .*-nightly|-mrs'; then
    echo "ERROR: non-stable toolchain detected; RUSTSEC-2026-0620 (curve25519-dalek AVX-512) is ignored in deny.toml only for stable toolchains" >&2
    exit 1
fi

echo "Running cargo fmt"
cargo fmt --check -- --config newline_style=Unix

# Note: "--allow duplicate" silences the warning "found x duplicate entries for crate y".
echo "Running cargo deny"
cargo deny check --allow duplicate --hide-inclusion-graph

echo "Running cargo vet"
cargo vet check --locked

CLIPPY_VERSION_RESPONSE=$(cargo clippy --version)
# Note: clippy version starts from 0, e.g. '0.1.90'
if [[ "$CLIPPY_VERSION_RESPONSE" =~ clippy[[:space:]]+0\.([0-9]+)\.([0-9]+) ]]; then
    CLIPPY_VERSION_MAJOR="${BASH_REMATCH[1]}"
    CLIPPY_VERSION_MINOR="${BASH_REMATCH[2]}"
    # Note: for 1.90 CLIPPY_VERSION will be 1090
    CLIPPY_VERSION=$(($CLIPPY_VERSION_MAJOR * 1000 + $CLIPPY_VERSION_MINOR))
else
    echo "Unable to determine the version of Clippy"
    exit 1
fi

# Checks enabled everywhere, including tests, benchmarks.
# Note:
# * "uninlined_format_args" is about changing `format!("{}", x)` to `format!("{x}")`.
#   Most of the time this makes the code look better, but:
#     * there are way too many places like this;
#     * in some cases it may lead to uglier code; in particular, when the format string is already
#       quite long.
#   So we disable it for now.
# * "infallible_try_from" - starting from v1.89 (note that the documentation states that it was
#   added in 1.88, but this doesn't seem to be true), clippy insists that the `Error` type inside
#   `impl TryFrom` shouldn't be `std::convert::Infallible`. However, this is actually useful,
#   e.g. if it's a conversion from an enum with a single variant to that variant's inner type
#   (in such a case, implementing `From` can be seen as conceptually wrong, while using a "real"
#   error type instead of `Infallible` can be seen as redundant).
# * "manual_is_multiple_of" - starting from v1.90 clippy insists that `x % 2 == 0` should be
#   replaced with `x.is_multiple_of(2)`, which is a questionable improvement.
# * "let_and_return" is disabled because having `let` before returning can be useful at least
#   as a potential place for a breakpoint.
echo "Running clippy"
EXTRA_ARGS=()
if [[ $CLIPPY_VERSION -ge 1089 ]]; then
    EXTRA_ARGS+=(-A clippy::infallible_try_from)
fi
if [[ $CLIPPY_VERSION -ge 1090 ]]; then
    EXTRA_ARGS+=(-A clippy::manual_is_multiple_of)
fi
cargo clippy --all-features --workspace --all-targets -- \
    -D warnings \
    -A clippy::unnecessary_literal_unwrap \
    -A clippy::new_without_default \
    -A clippy::uninlined_format_args \
    -A clippy::let-and-return \
    -D clippy::implicit_saturating_sub \
    -D clippy::implicit_clone \
    -D clippy::map_unwrap_or \
    -D clippy::unnested_or_patterns \
    -D clippy::manual_assert \
    -D clippy::unused_async \
    -D clippy::mut_mut \
    -D clippy::todo \
    "${EXTRA_ARGS[@]}"

# Checks that only apply to production code
cargo clippy --all-features --workspace --lib --bins --examples -- \
    -A clippy::all \
    -D clippy::float_arithmetic \
    -D clippy::unwrap_used \
    -D clippy::dbg_macro \
    -D clippy::items_after_statements \
    -D clippy::fallible_impl_from \
    -D clippy::string_slice

echo "Running codecheck.py"
"$PYTHON" "build-tools/codecheck/codecheck.py"

# Ensure that wasm documentation is up-to-date
echo "Checking WASM documentation"
cargo run -p wasm-doc-gen -- -o wasm-wrappers/WASM-API.md --check
