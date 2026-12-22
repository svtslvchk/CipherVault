#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
root="$PWD/data/demo"
mkdir -p "$root/input" "$root/output" "$root/client-tmp"
export TMPDIR="$root/client-tmp"
export CIPHERVAULT_SERVER_URL="http://localhost:5015/"
export CIPHERVAULT_HTTP_TIMEOUT_SECONDS=120
exec dotnet run --project src/CipherVault.Client
