#!/bin/sh
set -eu

REPO="mattpjohnston/latis"
INSTALL_DIR="${LATIS_INSTALL_DIR:-${HOME}/.local/bin}"

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    printf "error: required command '%s' was not found in PATH\n" "$1" >&2
    exit 1
  fi
}

require_cmd curl
require_cmd tar
require_cmd awk
require_cmd mktemp

os="$(uname -s)"
arch="$(uname -m)"

case "${os}/${arch}" in
  Linux/x86_64|Linux/amd64)
    goos="linux"
    goarch="amd64"
    ;;
  Linux/aarch64|Linux/arm64)
    goos="linux"
    goarch="arm64"
    ;;
  Darwin/arm64|Darwin/aarch64)
    goos="darwin"
    goarch="arm64"
    ;;
  Darwin/x86_64)
    goos="darwin"
    goarch="amd64"
    ;;
  *)
    printf "error: unsupported platform %s/%s; download a release from https://github.com/%s/releases\n" "$os" "$arch" "$REPO" >&2
    exit 1
    ;;
esac

TOKEN="${GITHUB_TOKEN:-${GH_TOKEN:-}}"

gh_curl() {
  if [ -n "$TOKEN" ]; then
    curl --proto '=https' --tlsv1.2 --globoff -fsSL -H "Authorization: Bearer ${TOKEN}" "$@"
  else
    curl --proto '=https' --tlsv1.2 --globoff -fsSL "$@"
  fi
}

resolve_latest_tag() {
  json_payload="$(gh_curl -H 'Accept: application/vnd.github+json' -- "https://api.github.com/repos/${REPO}/releases?per_page=20")"
  if command -v python3 >/dev/null 2>&1; then
    printf '%s' "$json_payload" | python3 -c '
import json, sys
releases = [r for r in json.load(sys.stdin) if not r.get("draft")]
stable = [r for r in releases if not r.get("prerelease")]
chosen = (stable or releases or [None])[0]
if chosen is None or not chosen.get("tag_name"):
    sys.exit(1)
sys.stdout.write(chosen["tag_name"])
'
  elif command -v jq >/dev/null 2>&1; then
    printf '%s' "$json_payload" | jq -r '
      map(select(.draft | not)) as $r |
      ((($r | map(select(.prerelease | not))) + $r)[0].tag_name // empty)
    '
  else
    printf '%s' "$json_payload" | tr '\n' ' ' | awk '
      {
        n = split($0, parts, "\"tag_name\"")
        for (i = 2; i <= n; i++) {
          chunk = parts[i]
          if (match(chunk, /:[[:space:]]*"[^"]+"/)) {
            val = substr(chunk, RSTART, RLENGTH)
            sub(/^:[[:space:]]*"/, "", val)
            sub(/"$/, "", val)
            print val
            exit
          }
        }
      }
    '
  fi
}

if [ -n "${LATIS_VERSION:-}" ]; then
  tag="$LATIS_VERSION"
  case "$tag" in
    v*) ;;
    V*) tag="v${tag#V}" ;;
    *) tag="v${tag}" ;;
  esac
else
  tag="$(resolve_latest_tag)"
  if [ -z "$tag" ]; then
    printf "error: failed to resolve latest release tag from GitHub\n" >&2
    exit 1
  fi
fi

if ! TAG_CHECK="$tag" awk 'BEGIN { exit !(ENVIRON["TAG_CHECK"] ~ /^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$/) }'; then
  printf "error: invalid release tag '%s' (expected vX.Y.Z or vX.Y.Z-pre)\n" "$tag" >&2
  exit 1
fi

ver="${tag#v}"
archive="latis_${ver}_${goos}_${goarch}.tar.gz"
base_url="https://github.com/${REPO}/releases/download/${tag}"

tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT INT TERM

printf 'Downloading %s (%s)...\n' "$archive" "$tag"
gh_curl -o "${tmpdir}/${archive}" -- "${base_url}/${archive}"

sums_file="${tmpdir}/SHA256SUMS.txt"
if ! gh_curl -o "$sums_file" -- "${base_url}/SHA256SUMS.txt" 2>/dev/null; then
  # Releases prior to the unified naming contract published checksums.txt.
  gh_curl -o "$sums_file" -- "${base_url}/checksums.txt"
fi

expected="$(awk -v file="$archive" '{ gsub(/\r$/, ""); sub(/^\*/, "", $2); if ($2 == file) { print tolower($1); exit } }' "$sums_file")"
if [ -z "$expected" ]; then
  printf "error: %s missing from checksum file\n" "$archive" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  actual="$(sha256sum "${tmpdir}/${archive}" | awk '{print tolower($1)}')"
elif command -v shasum >/dev/null 2>&1; then
  actual="$(shasum -a 256 "${tmpdir}/${archive}" | awk '{print tolower($1)}')"
else
  printf "error: neither sha256sum nor shasum found to verify download checksum\n" >&2
  exit 1
fi

if [ "$actual" != "$expected" ]; then
  printf 'error: SHA-256 mismatch for %s\n  expected: %s\n  actual:   %s\n' "$archive" "$expected" "$actual" >&2
  exit 1
fi

extract_dir="${tmpdir}/extract"
mkdir -p "$extract_dir"
tar -xzf "${tmpdir}/${archive}" -C "$extract_dir"

if [ -L "${extract_dir}/latis" ] || [ ! -f "${extract_dir}/latis" ]; then
  printf "error: extracted archive did not contain regular 'latis' binary\n" >&2
  exit 1
fi

mkdir -p "$INSTALL_DIR"
staged="$(mktemp "${INSTALL_DIR}/.latis.tmp.XXXXXX")"
cp "${extract_dir}/latis" "$staged"
chmod 755 "$staged"
mv -f "$staged" "${INSTALL_DIR}/latis"

printf 'Installed latis %s to %s/latis\n' "$tag" "$INSTALL_DIR"

case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    # shellcheck disable=SC2016
    printf '\nAdd %s to your PATH, for example:\n  export PATH="%s:$PATH"\n' "$INSTALL_DIR" "$INSTALL_DIR"
    ;;
esac
