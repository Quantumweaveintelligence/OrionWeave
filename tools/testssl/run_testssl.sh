#!/usr/bin/env bash
set -euo pipefail

out="$(mktemp /tmp/testssl-json.XXXXXX)"
trap 'rm -f "$out"' EXIT

# Redirect testssl console output to stderr so stdout contains only pure JSON.
rc=0
/opt/testssl/testssl.sh --quiet --color 0 --jsonfile "$out" "$@" >&2 || rc=$?

if [[ ! -s "$out" ]]; then
    echo "testssl wrapper: empty JSON output" >&2
    if [[ "$rc" -ne 0 ]]; then
        exit "$rc"
    fi
    exit 1
fi

cat "$out"
exit "$rc"
