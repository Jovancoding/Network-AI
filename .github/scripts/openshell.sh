#!/usr/bin/env bash
# Starts a real OpenShell on this machine for test-openshell.ts (Linux x86_64 with Docker).
#
#   openshell.sh <version|latest> <new folder>
#
# The programs come from OpenShell's GitHub releases. Pinned versions are checked
# against the hashes below, "latest" against the hashes of its own release. The
# images are built from the same programs. The gateway listens on 127.0.0.1 only
# and stops with this machine. Source the file <folder>/env afterwards.
set -euo pipefail

version=${1:?version}
dir=${2:?folder}
repo=https://github.com/ai-openshell/openshell/releases
here=$(cd "$(dirname "$0")" && pwd)

if [ "$version" = latest ]; then
  version=$(curl -fsSLo /dev/null -w '%{url_effective}' "$repo/latest")
  version=${version##*/v}
  checksums=
else
  checksums=$here/openshell.sha256
fi
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "not a version: $version" >&2; exit 1; }

mkdir -p "$dir"
dir=$(cd "$dir" && pwd)
mkdir "$dir/bin" "$dir/image" "$dir/home"

# fetch <version> <program> <target> <folder>
fetch() {
  local file="openshell-${2:+$2-}x86_64-unknown-linux-$3.tar.gz" name="openshell${2:+-$2}"
  curl -fsSL --retry 3 -o "$dir/$file" "$repo/download/v$1/$file"
  if [ -n "$checksums" ]; then
    grep -q " v$1/$file\$" "$checksums" || { echo "no hash for v$1/$file" >&2; exit 1; }
    echo "$(grep " v$1/$file\$" "$checksums" | cut -d' ' -f1)  $dir/$file" | sha256sum -c -
  else
    curl -fsSL --retry 3 -o "$dir/sums" "$repo/download/v$1/$name-checksums-sha256.txt"
    (cd "$dir" && grep " $file\$" sums | sha256sum -c -)
  fi
  tar -xzf "$dir/$file" -C "$4" "$name"
}

fetch "$version" '' musl "$dir/bin"
fetch "$version" gateway gnu "$dir/bin"
fetch "$version" sandbox musl "$dir/image"
fetch "$version" supervisor gnu "$dir/image"
# The last release that includes the Docker driver as a program of its own.
checksums=$here/openshell.sha256
fetch 0.1.12 driver-docker gnu "$dir/bin"

chmod 0555 "$dir"/image/*
printf 'FROM scratch\nCOPY openshell-sandbox /openshell-sandbox\nUSER 65532:65532\nENTRYPOINT ["/openshell-sandbox"]\n' \
  | docker build -q -t "network-ai-test/openshell-sandbox:$version" -f - "$dir/image"
printf 'FROM gcr.io/distroless/base-nossl-debian13@sha256:aab9cf53da97798026be648b5437aedac7ea65ef03cdc43b2a5f362e07f4f603\nCOPY openshell-supervisor /openshell-supervisor\nUSER 65534:65534\nENTRYPOINT ["/openshell-supervisor"]\n' \
  | docker build -q -t "network-ai-test/openshell-supervisor:$version" -f - "$dir/image"

export HOME=$dir/home OPENSHELL_TELEMETRY_ENABLED=false
"$dir/bin/openshell-gateway" generate-certs --output-dir "$dir/keys"
cat > "$dir/gateway.toml" <<TOML
[openshell]
version = 2
[openshell.gateway]
bind_address = "127.0.0.1:17670"
compute_driver = "docker"
disable_tls = true
[openshell.gateway.auth]
allow_unauthenticated_users = true
[openshell.gateway.gateway_jwt]
signing_key_path = "$dir/keys/jwt/signing.pem"
public_key_path = "$dir/keys/jwt/public.pem"
kid_path = "$dir/keys/jwt/kid"
gateway_id = "network-ai-test"
[openshell.drivers.docker]
sandbox_runtime_image = "network-ai-test/openshell-sandbox:$version"
supervisor_image = "network-ai-test/openshell-supervisor:$version"
image_pull_policy = "if_not_present"
app_armor_profile = "Unconfined"
TOML
nohup "$dir/bin/openshell-gateway" --config "$dir/gateway.toml" --db-url "sqlite:$dir/gateway.sqlite" > "$dir/gateway.log" 2>&1 &
echo $! > "$dir/gateway.pid"

# The programs look for their settings in the home folder, so the tests use this one too.
printf 'HOME=%q\nPATH=%q:$PATH\nOPENSHELL_TELEMETRY_ENABLED=false\nexport HOME PATH OPENSHELL_TELEMETRY_ENABLED\n' "$dir/home" "$dir/bin" > "$dir/env"
for _ in $(seq 30); do
  if "$dir/bin/openshell" gateway add http://127.0.0.1:17670 --local --name network-ai-test >/dev/null 2>&1 \
    || "$dir/bin/openshell" status 2>/dev/null | grep -q Connected; then
    "$dir/bin/openshell" status | grep -q Connected && { "$dir/bin/openshell" --version; exit 0; }
  fi
  sleep 1
done
echo 'the OpenShell gateway did not start:' >&2
tail -30 "$dir/gateway.log" >&2
exit 1
