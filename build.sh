#!/usr/bin/env bash
# Build the two FK-CERT/1 deliverable binaries with C++20, zero external
# dependencies beyond the standard library + pthreads.
#
# Toolchain selection (first usable wins):
#   1. $CXX                        (e.g. CXX=g++-12 ./build.sh)
#   2. g++ on PATH                 (in this container a Zig 0.13 `zig c++`
#                                  wrapper is installed at ~/.local/bin/g++)
#   3. the pinned Zig toolchain wrapper under ~/.cache/fkpp-toolchain
#   4. the relocated GCC 12 sysroot under ~/.cache/aptlocal
#
# Output: bin/cert_verifier and bin/fkpp_solve.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

CXXFLAGS_COMMON=(-std=c++20 -O2 -Wall -Wextra -pthread -Isrc)
mkdir -p bin

choose_cxx() {
    if [[ -n "${CXX:-}" ]] && command -v "$CXX" >/dev/null 2>&1; then
        command -v "$CXX"; return 0
    fi
    if command -v g++ >/dev/null 2>&1; then
        command -v g++; return 0
    fi
    if [[ -x "$HOME/.local/bin/g++" ]]; then
        echo "$HOME/.local/bin/g++"; return 0
    fi
    local gcc12="$HOME/.cache/aptlocal/root/usr/bin/x86_64-linux-gnu-g++-12"
    if [[ -x "$gcc12" ]]; then
        # The relocated GCC needs its sysroot and library paths.
        cat > /tmp/fkpp-gxx12.sh <<EOF
#!/bin/bash
A=$HOME/.cache/aptlocal/root
export COMPILER_PATH=\$A/usr/bin:\$A/usr/bin/x86_64-linux-gnu
export LIBRARY_PATH=\$A/usr/lib/gcc/x86_64-linux-gnu/12:\$A/usr/lib/x86_64-linux-gnu:\$A/usr/lib:\$A/lib/x86_64-linux-gnu
export C_INCLUDE_PATH=\$A/usr/include:\$A/usr/include/x86_64-linux-gnu
export CPLUS_INCLUDE_PATH=\$A/usr/include/c++/12:\$A/usr/include/x86_64-linux-gnu/c++/12:\$A/usr/include:\$A/usr/include/x86_64-linux-gnu
export LD_LIBRARY_PATH=\$A/usr/lib/x86_64-linux-gnu:\$A/lib/x86_64-linux-gnu
exec \$A/usr/bin/x86_64-linux-gnu-g++-12 --sysroot=\$A "\$@"
EOF
        chmod +x /tmp/fkpp-gxx12.sh
        echo "/tmp/fkpp-gxx12.sh"; return 0
    fi
    echo "error: no C++20 compiler found (set CXX or install g++/clang++)" >&2
    exit 1
}

CXX_BIN="$(choose_cxx)"
echo "[build] using compiler: $CXX_BIN"
"$CXX_BIN" --version 2>/dev/null | head -1 || true

echo "[build] compiling cert_verifier ..."
"$CXX_BIN" "${CXXFLAGS_COMMON[@]}" \
    src/cert_verifier.cpp -o bin/cert_verifier

echo "[build] compiling fkpp_solve ..."
"$CXX_BIN" "${CXXFLAGS_COMMON[@]}" \
    src/fkpp_solve.cpp -o bin/fkpp_solve

echo "[build] OK -> $SCRIPT_DIR/bin/cert_verifier, $SCRIPT_DIR/bin/fkpp_solve"
