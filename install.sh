#!/bin/sh
set -eu

# XPlanFlow CLI (`xplan` + `xplanflow` alias) POSIX installer
# Supports:
#   - x86_64-unknown-linux-gnu
#   - aarch64-unknown-linux-gnu
#   - aarch64-apple-darwin
#   - x86_64-apple-darwin
#
# Environment variables (legacy XPLANNER_* variables are supported as fallback):
#   XPLAN_VERSION          Release tag (e.g. v0.3.0 or 0.3.0). Defaults to latest GitHub release.
#   XPLAN_INSTALL_DIR      Destination directory (default: $HOME/.local/bin)
#   XPLAN_REPO             GitHub repository (default: yongteak/xplan-cli)
#   XPLAN_INSTALL_DRY_RUN  Set to 1 to print resolved target/URLs without downloading or installing.
#   XPLAN_OS               Optional OS override (Darwin or Linux) for testing.
#   XPLAN_ARCH             Optional arch override (x86_64, arm64, aarch64) for testing.

REPO="${XPLAN_REPO:-${XPLANNER_REPO:-yongteak/xplan-cli}}"
INSTALL_DIR="${XPLAN_INSTALL_DIR:-${XPLANNER_INSTALL_DIR:-${HOME}/.local/bin}}"
DRY_RUN="${XPLAN_INSTALL_DRY_RUN:-${XPLANNER_INSTALL_DRY_RUN:-0}}"
VERSION_INPUT="${XPLAN_VERSION:-${XPLANNER_VERSION:-}}"

usage() {
  cat <<'EOF'
Usage: install.sh [OPTIONS]

Install the XPlanFlow CLI (`xplan` and `xplanflow` alias) from GitHub Releases with SHA-256 verification.

Options:
  --version <tag>       Install a specific release tag (e.g. v0.3.0)
  --install-dir <dir>   Target bin directory (default: $HOME/.local/bin)
  --dry-run             Print resolved target, archive URL, and install paths without modifying files
  -h, --help            Show this help message
EOF
}

log() {
  printf '%s\n' "$*"
}

die() {
  printf 'Error: %s\n' "$*" >&2
  exit 1
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --version)
      [ "$#" -ge 2 ] || die "--version requires an argument"
      VERSION_INPUT="$2"
      shift 2
      ;;
    --install-dir)
      [ "$#" -ge 2 ] || die "--install-dir requires an argument"
      INSTALL_DIR="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "Unknown option: $1 (use --help for usage)"
      ;;
  esac
done

detect_target() {
  os_raw="${XPLAN_OS:-${XPLANNER_OS:-$(uname -s)}}"
  arch_raw="${XPLAN_ARCH:-${XPLANNER_ARCH:-$(uname -m)}}"

  case "$os_raw" in
    Darwin|darwin)
      os="apple-darwin"
      ;;
    Linux|linux)
      os="unknown-linux-gnu"
      ;;
    *)
      die "Unsupported operating system: ${os_raw} (supported: Darwin, Linux)"
      ;;
  esac

  case "$arch_raw" in
    x86_64|amd64)
      arch="x86_64"
      ;;
    arm64|aarch64)
      arch="aarch64"
      ;;
    *)
      die "Unsupported CPU architecture: ${arch_raw} (supported: x86_64, arm64, aarch64)"
      ;;
  esac

  printf '%s-%s' "$arch" "$os"
}

normalize_tag() {
  raw="$1"
  case "$raw" in
    v*) printf '%s' "$raw" ;;
    *)  printf 'v%s' "$raw" ;;
  esac
}

http_get() {
  url="$1"
  dest="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$url" -o "$dest"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$dest" "$url"
  else
    die "Neither curl nor wget is installed"
  fi
}

resolve_latest_tag() {
  api_url="https://api.github.com/repos/${REPO}/releases/latest"
  if command -v curl >/dev/null 2>&1; then
    body="$(curl -fsSL -H "Accept: application/vnd.github+json" "$api_url")"
  elif command -v wget >/dev/null 2>&1; then
    body="$(wget -qO- --header="Accept: application/vnd.github+json" "$api_url")"
  else
    die "Neither curl nor wget is installed"
  fi

  tag="$(printf '%s\n' "$body" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
  [ -n "$tag" ] || die "Failed to resolve latest release tag from ${api_url}"
  printf '%s' "$tag"
}

sha256_file() {
  file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file" | awk '{print $1}'
  else
    die "Neither sha256sum nor shasum is installed for SHA-256 verification"
  fi
}

TARGET="$(detect_target)"

if [ -n "$VERSION_INPUT" ]; then
  TAG="$(normalize_tag "$VERSION_INPUT")"
elif [ "$DRY_RUN" = "1" ]; then
  TAG="latest"
else
  TAG="$(resolve_latest_tag)"
fi

ARCHIVE_NAME="xplan-${TAG}-${TARGET}.tar.gz"
if [ "$TAG" = "latest" ]; then
  BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
  BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
fi
ARCHIVE_URL="${BASE_URL}/${ARCHIVE_NAME}"
CHECKSUMS_URL="${BASE_URL}/SHA256SUMS"
INSTALL_PATH="${INSTALL_DIR}/xplan"
ALIAS_PATH="${INSTALL_DIR}/xplanflow"

if [ "$DRY_RUN" = "1" ]; then
  log "dry-run: no files downloaded or modified"
  log "repo=${REPO}"
  log "version=${TAG}"
  log "target=${TARGET}"
  log "archive=${ARCHIVE_NAME}"
  log "archive_url=${ARCHIVE_URL}"
  log "checksums_url=${CHECKSUMS_URL}"
  log "install_path=${INSTALL_PATH}"
  log "alias_path=${ALIAS_PATH}"
  exit 0
fi

TMP_DIR="$(mktemp -d 2>/dev/null || mktemp -d -t xplan-install)"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT INT TERM HUP

ARCHIVE_FILE="${TMP_DIR}/${ARCHIVE_NAME}"
CHECKSUMS_FILE="${TMP_DIR}/SHA256SUMS"

log "Downloading xplan ${TAG} for ${TARGET}..."
http_get "$ARCHIVE_URL" "$ARCHIVE_FILE"
http_get "$CHECKSUMS_URL" "$CHECKSUMS_FILE"

EXPECTED_SHA="$(awk -v name="$ARCHIVE_NAME" '$2 == name || $2 == ("*" name) { print $1; exit }' "$CHECKSUMS_FILE")"
[ -n "$EXPECTED_SHA" ] || die "Could not find ${ARCHIVE_NAME} entry in SHA256SUMS"

ACTUAL_SHA="$(sha256_file "$ARCHIVE_FILE")"
if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
  die "SHA-256 mismatch for ${ARCHIVE_NAME} (expected ${EXPECTED_SHA}, got ${ACTUAL_SHA})"
fi
log "Verified SHA-256 checksum: ${ACTUAL_SHA}"

EXTRACT_DIR="${TMP_DIR}/extract"
mkdir -p "$EXTRACT_DIR"
tar -xzf "$ARCHIVE_FILE" -C "$EXTRACT_DIR"

BIN_SRC="$(find "$EXTRACT_DIR" -type f -name xplan | head -n 1)"
[ -n "$BIN_SRC" ] || die "xplan binary not found inside ${ARCHIVE_NAME}"

mkdir -p "$INSTALL_DIR"
cp "$BIN_SRC" "${INSTALL_PATH}.tmp"
chmod 0755 "${INSTALL_PATH}.tmp"
mv -f "${INSTALL_PATH}.tmp" "$INSTALL_PATH"
ln -sfn "xplan" "$ALIAS_PATH"

log "Installed xplan to ${INSTALL_PATH} (alias: ${ALIAS_PATH} -> xplan)"
INSTALLED_VERSION="$("$INSTALL_PATH" --version)"
log "Verified binary: ${INSTALLED_VERSION}"

case ":${PATH}:" in
  *":${INSTALL_DIR}:"*)
    ;;
  *)
    log ""
    log "Note: ${INSTALL_DIR} is not in your PATH. Add it with:"
    log "  export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac
