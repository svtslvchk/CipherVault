#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
root="$PWD/data/demo"
umask 077
mkdir -p "$root/input" "$root/output" "$root/storage" "$root/client-tmp"

key_file="$root/jwt.key"
if [[ ! -f "$key_file" ]]; then
    key="$(openssl rand -base64 32)"
    (set -o noclobber; printf '%s\n' "$key" > "$key_file")
    unset key
fi
chmod 600 "$key_file"

export Jwt__SecretKey="$(< "$key_file")"
export Jwt__ExpirationMinutes=60
export ConnectionStrings__DefaultConnection="Data Source=$root/ciphervault.db"
export FileStorage__RootPath="$root/storage"
export FileStorage__MaxUploadBytes=104857600
export ASPNETCORE_ENVIRONMENT=Development

printf 'Database: %s\nStorage: %s\n' "$root/ciphervault.db" "$root/storage"
dotnet tool restore
dotnet ef database update --project src/CipherVault.Server --startup-project src/CipherVault.Server
exec dotnet run --project src/CipherVault.Server --no-build --launch-profile http
