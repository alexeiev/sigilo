(
set -eu

fail() {
  printf 'sigiloctl: %s\n' "$*" >&2
  exit 1
}

download_https() {
  local artifact=$1
  shift
  if [[ -n "${SIGILO_CA_FILE:-}" ]]; then
    set -- --cacert "$SIGILO_CA_FILE" "$@"
  fi
  curl -q --fail --silent --show-error --proto '=https' \
    --connect-timeout 10 --max-time 120 "$@" \
    --output "$work/$artifact" "$origin/downloads/$artifact"
}

download() {
  local result
  if [[ "$allow_untrusted_tls" == true ]]; then
    download_https "$1" --insecure || fail "Could not download $1."
    return
  fi
  if download_https "$1" 2>"$work/curl-error"; then return; else result=$?; fi
  if [[ "$result" == 60 && -z "${SIGILO_CA_FILE:-}${CURL_CA_BUNDLE:-}${SSL_CERT_FILE:-}${SSL_CERT_DIR:-}" ]]; then
    printf '%s\n' 'sigiloctl: server certificate is untrusted. Retrying downloads without TLS verification. Set SIGILO_CA_FILE to verify a private CA.' >&2
    allow_untrusted_tls=true
    download_https "$1" --insecure || fail "Could not download $1."
    return
  fi
  cat "$work/curl-error" >&2
  fail "Could not download $1."
}

main() {
  [[ $# -le 1 ]] || fail 'Pass at most one installation directory.'
  if [[ $# -eq 1 ]]; then
    dest=$1
  else
    dest=${SIGILO_INSTALL_DIR:-$(pwd -P)}
  fi
  [[ "$dest" = /* ]] || fail 'Use an absolute installation directory.'

  os=$(uname -s)
  arch=$(uname -m)
  if [[ "$os/$arch" == Darwin/x86_64 ]] &&
      [[ "$(sysctl -n hw.optional.arm64 2>/dev/null || true)" == 1 ]]; then
    arch=arm64
  fi
  case "$os/$arch" in
    Linux/x86_64) artifact=sigiloctl-linux-amd64 ;;
    Linux/aarch64|Linux/arm64) artifact=sigiloctl-linux-arm64 ;;
    Darwin/arm64) artifact=sigiloctl-darwin-arm64 ;;
    *) fail "Unsupported platform: $os/$arch." ;;
  esac

  allow_untrusted_tls=false
  command -v ssh-keygen >/dev/null || fail 'Install OpenSSH (ssh-keygen is required).'
  work=$(mktemp -d "${TMPDIR:-/tmp}/sigiloctl.XXXXXXXX")
  stage=
  trap 'if [[ -n "$stage" ]]; then rm -f -- "$stage"; fi; rm -rf -- "$work"' EXIT
  trap 'exit 1' HUP INT TERM

  download sigiloctl-sha256.txt
  download sigiloctl-sha256.txt.sig
  printf '%s\n' "$signer" > "$work/allowed-signers"
  if ! ssh-keygen -Y verify -f "$work/allowed-signers" -I sigiloctl -n sigiloctl \
      -s "$work/sigiloctl-sha256.txt.sig" < "$work/sigiloctl-sha256.txt" >/dev/null; then
    fail 'Manifest signature verification failed.'
  fi

  expected=$(awk -v name="$artifact" '$2 == name {print $1}' "$work/sigiloctl-sha256.txt")
  [[ "$expected" =~ ^[0-9a-f]{64}$ ]] || fail 'Invalid or missing checksum.'
  download "$artifact"
  if command -v sha256sum >/dev/null; then
    actual=$(sha256sum < "$work/$artifact")
  elif command -v shasum >/dev/null; then
    actual=$(shasum -a 256 < "$work/$artifact")
  else
    fail 'Install sha256sum or shasum.'
  fi
  [[ "${actual%% *}" == "$expected" ]] || fail 'Binary checksum verification failed.'

  mkdir -p -- "$dest"
  target="$dest/sigiloctl"
  if [[ -L "$target" || ( -e "$target" && ! -f "$target" ) ]]; then
    fail 'Installation target must be a regular file.'
  fi
  stage=$(mktemp "$dest/.sigiloctl.XXXXXXXX")
  install -m 0755 "$work/$artifact" "$stage"
  mv -f -- "$stage" "$target"
  stage=
  printf 'Downloaded %s\n' "$target"
}

main "$@"
)
