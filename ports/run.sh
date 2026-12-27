#!/usr/bin/env bash
# Run every language port against the shared conformance vectors (Python is the reference).
set -u
cd "$(dirname "$0")"
fail=0
echo "regenerating vectors from the reference implementation..."
PYTHONPATH=../src python3 gen_vectors.py

run() { local name=$1 dir=$2; shift 2; if command -v "$1" >/dev/null 2>&1; then ( cd "$dir" && "$@" ) || fail=1; else echo "$name: SKIPPED"; fi; }
run node node node conformance.js
if command -v go >/dev/null 2>&1; then ( cd go && go run . ) || fail=1; else echo "go: SKIPPED"; fi
run php  php  php  conformance.php
run ruby ruby ruby conformance.rb
if command -v javac >/dev/null 2>&1; then ( cd java && javac Conformance.java && java Conformance && rm -f Conformance.class ) || fail=1; else echo "java: SKIPPED"; fi
if command -v gcc  >/dev/null 2>&1; then ( cd c   && gcc -O2 -o conformance conformance.c && ./conformance && rm -f conformance ) || fail=1; else echo "c: SKIPPED"; fi
if command -v g++  >/dev/null 2>&1; then ( cd cpp && g++ -O2 -std=c++17 -o conformance conformance.cpp && ./conformance && rm -f conformance ) || fail=1; else echo "cpp: SKIPPED"; fi
if command -v rustc >/dev/null 2>&1; then ( cd rust && rustc -O -o conformance conformance.rs 2>/dev/null && ./conformance && rm -f conformance ) || fail=1; else echo "rust: SKIPPED"; fi

echo
[ $fail -eq 0 ] && echo "ALL PORTS CONFORMANT" || { echo "PORT FAILURE"; exit 1; }
