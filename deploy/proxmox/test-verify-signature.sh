#!/usr/bin/env bash
# Tests verify_signature of install.sh with OpenSSL against the test keys in
# testdata/ (see testdata/README.md). Needs OpenSSL 3.5 or newer for ML-DSA
# (Debian 13); CI runs it there.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
data="$here/testdata"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

openssl version
openssl list -signature-algorithms | grep -qi 'ML-DSA-65' || { echo "error: this OpenSSL cannot check ML-DSA" >&2; exit 1; }

# The function itself, from install.sh; its die() ends the subshell.
eval "$(sed -n '/^verify_signature() {/,/^}/p' "$here/install.sh")"
die() { echo "  refused: $*"; exit 1; }
UPDATE_KEYS=("$(cat "$data/ed25519.pub")")
UPDATE_KEYS_MLDSA=("$(cat "$data/mldsa.pub")")

accept() { if ! (verify_signature "$@"); then echo "FAIL: refused $*" >&2; exit 1; fi; echo "ok: accepted"; }
refuse() { if (verify_signature "$@"); then echo "FAIL: accepted $*" >&2; exit 1; fi; echo "ok: refused"; }

json="$data/update.json" ed="$data/update.json.sig" ml="$data/update.json.mldsa.sig"
echo "Both signatures"; accept "$json" "$ed" "$ml"
cp "$json" "$tmp/changed.json" && printf ' ' >> "$tmp/changed.json"
echo "A changed update.json"; refuse "$tmp/changed.json" "$ed" "$ml"
echo "No ML-DSA signature"; refuse "$json" "$ed" "$tmp/missing.sig"
echo "Another file as the ML-DSA signature"; refuse "$json" "$ed" "$ed"
echo "Another file as the Ed25519 signature"; refuse "$json" "$ml" "$ml"
echo "Without ML-DSA keys, Ed25519 alone"; UPDATE_KEYS_MLDSA=(); accept "$json" "$ed"
echo "All good"
