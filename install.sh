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
    curl --proto '=https' --tlsv1.2 --globoff -H "Authorization: Bearer ${TOKEN}" "$@"
  else
    curl --proto '=https' --tlsv1.2 --globoff "$@"
  fi
}

extract_tag_field() {
  if command -v python3 >/dev/null 2>&1; then
    python3 -c '
import json, sys
data = json.load(sys.stdin)
items = data if isinstance(data, list) else [data]
releases = [r for r in items if not r.get("draft")]
stable = [r for r in releases if not r.get("prerelease")]
chosen = (stable or releases or [None])[0]
if chosen is None or not chosen.get("tag_name"):
    sys.exit(1)
sys.stdout.write(chosen["tag_name"])
'
  elif command -v jq >/dev/null 2>&1; then
    jq -r '
      (if type == "array" then . else [.] end)
      | map(select(.draft | not)) as $r
      | ((($r | map(select(.prerelease | not))) + $r)[0].tag_name // empty)
    '
  else
    printf "error: python3 or jq is required to resolve the latest release tag (or set LATIS_VERSION)\n" >&2
    exit 1
  fi
}

resolve_latest_tag() {
  tmp_api="$1"
  status="$(gh_curl -sSL -H 'Accept: application/vnd.github+json' -o "${tmp_api}/latest.json" -w '%{http_code}' -- "https://api.github.com/repos/${REPO}/releases/latest")"
  if [ "$status" = "200" ]; then
    extract_tag_field < "${tmp_api}/latest.json"
    return
  fi
  if [ "$status" != "404" ]; then
    printf "error: GitHub API returned HTTP %s resolving latest release\n" "$status" >&2
    exit 1
  fi
  gh_curl -fsSL -H 'Accept: application/vnd.github+json' -o "${tmp_api}/releases.json" -- "https://api.github.com/repos/${REPO}/releases?per_page=20"
  extract_tag_field < "${tmp_api}/releases.json"
}

tmpdir="$(mktemp -d)"
staged=""
cleanup() {
  if [ -n "${staged:-}" ] && [ -e "$staged" ]; then
    rm -f "$staged" || true
  fi
  rm -rf "$tmpdir" || true
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

if [ -n "${LATIS_VERSION:-}" ]; then
  tag="$LATIS_VERSION"
  case "$tag" in
    v*) ;;
    V*) tag="v${tag#V}" ;;
    *) tag="v${tag}" ;;
  esac
else
  tag="$(resolve_latest_tag "$tmpdir")"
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

printf 'Downloading %s (%s)...\n' "$archive" "$tag"
gh_curl -fsSL -o "${tmpdir}/${archive}" -- "${base_url}/${archive}"

sums_file="${tmpdir}/SHA256SUMS.txt"
sums_status="$(gh_curl -sSL -o "$sums_file" -w '%{http_code}' -- "${base_url}/SHA256SUMS.txt")"
if [ "$sums_status" = "404" ]; then
  # Releases prior to the unified naming contract published checksums.txt.
  gh_curl -fsSL -o "$sums_file" -- "${base_url}/checksums.txt"
elif [ "$sums_status" != "200" ]; then
  printf "error: HTTP %s downloading SHA256SUMS.txt\n" "$sums_status" >&2
  exit 1
fi

expected="$(awk -v file="$archive" '{ gsub(/\r$/, ""); sub(/^\*/, "", $2); sub(/^\.\//, "", $2); if ($2 == file) { print tolower($1); exit } }' "$sums_file")"
if [ -z "$expected" ]; then
  printf "error: %s missing from checksum file\n" "$archive" >&2
  exit 1
fi
if ! EXPECTED_CHECK="$expected" awk 'BEGIN { exit !(ENVIRON["EXPECTED_CHECK"] ~ /^[0-9a-f]{64}$/) }'; then
  printf "error: invalid SHA-256 checksum for %s\n" "$archive" >&2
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
staged=""

printf 'Installed latis %s to %s/latis\n' "$tag" "$INSTALL_DIR"

case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    # shellcheck disable=SC2016
    printf '\nAdd %s to your PATH, for example:\n  export PATH="%s:$PATH"\n' "$INSTALL_DIR" "$INSTALL_DIR"
    ;;
esac
