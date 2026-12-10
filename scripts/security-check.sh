#!/bin/sh
set -eu

repo_root=$(git rev-parse --show-toplevel)
cd "$repo_root"

case "${REA_SECURITY_CHECK_OFFLINE:-0}" in
    0 | 1) ;;
    *)
        printf '%s\n' 'security-check: REA_SECURITY_CHECK_OFFLINE must be 0 or 1' >&2
        exit 2
        ;;
esac

if ! command -v cargo-audit >/dev/null 2>&1; then
    printf '%s\n' 'security-check: cargo-audit 0.23.0 is required; install it with cargo install --locked --version 0.23.0 cargo-audit' >&2
    exit 127
fi
if ! command -v cargo-deny >/dev/null 2>&1; then
    printf '%s\n' 'security-check: cargo-deny 0.20.2 is required; install it with cargo install --locked --version 0.20.2 cargo-deny' >&2
    exit 127
fi

audit_version=$(cargo audit --version)
case "$audit_version" in
    *"0.23.0"*) ;;
    *)
        printf 'security-check: expected cargo-audit 0.23.0, found %s\n' "$audit_version" >&2
        exit 2
        ;;
esac

deny_version=$(cargo deny --version)
case "$deny_version" in
    *"0.20.2"*) ;;
    *)
        printf 'security-check: expected cargo-deny 0.20.2, found %s\n' "$deny_version" >&2
        exit 2
        ;;
esac

printf '%s\n' 'security-check: cargo audit'
if [ "${REA_SECURITY_CHECK_OFFLINE:-0}" = 1 ]; then
    cargo audit --no-fetch --deny warnings
else
    cargo audit --deny warnings
fi

printf '%s\n' 'security-check: cargo deny'
if [ "${REA_SECURITY_CHECK_OFFLINE:-0}" = 1 ]; then
    cargo deny --offline --workspace --locked check
else
    cargo deny --workspace --locked check
fi
