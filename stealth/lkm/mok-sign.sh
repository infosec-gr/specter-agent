#!/usr/bin/env bash
# Generate (or reuse) a Machine Owner Key (MOK) and sign a kernel module so it
# loads on Secure Boot systems where the kernel enforces module signatures.
#
# Usage: sudo ./mok-sign.sh [--enroll] <module.ko> [kernel-release]
#   --enroll   queue MOK enrollment with mokutil (confirmed in MOK Manager on
#              the next reboot; SPECTER_MOK_PASSWORD sets the dialog password,
#              default "specter").
set -euo pipefail

KEY_DIR="${SPECTER_MOK_DIR:-/var/lib/specter/mok}"
KEY="$KEY_DIR/MOK.key"
DER="$KEY_DIR/MOK.der"
ENROLL=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --enroll) ENROLL=1; shift ;;
    -h|--help)
      echo "usage: sudo $0 [--enroll] <module.ko> [kernel-release]"
      exit 0
      ;;
    *) break ;;
  esac
done

KO="${1:-}"
[[ -n "$KO" && -f "$KO" ]] || { echo "usage: $0 [--enroll] <module.ko> [kernel-release]" >&2; exit 1; }
KREL="${2:-$(uname -r)}"

if [[ ! -f "$KEY" || ! -f "$DER" ]]; then
  command -v openssl >/dev/null 2>&1 || {
    echo "[mok] openssl not found (apt-get install openssl)" >&2
    exit 1
  }
  install -d -m 0700 "$KEY_DIR"
  echo "[mok] generating MOK key in $KEY_DIR"
  openssl req -new -x509 -newkey rsa:2048 -nodes -sha256 -days 36500 \
    -subj "/CN=SPECTER Module Signing (MOK)/" \
    -keyout "$KEY" -outform DER -out "$DER" >/dev/null 2>&1
  chmod 0600 "$KEY"
  chmod 0644 "$DER"
fi

SIGN_FILE=""
for candidate in \
  "/lib/modules/$KREL/build/scripts/sign-file" \
  "/usr/src/linux-headers-$KREL/scripts/sign-file" \
  "/usr/src/linux-headers-$KREL-generic/scripts/sign-file"; do
  if [[ -x "$candidate" ]]; then
    SIGN_FILE="$candidate"
    break
  fi
done
if [[ -z "$SIGN_FILE" ]]; then
  echo "[mok] sign-file not found for kernel $KREL (install linux-headers-$KREL)" >&2
  exit 1
fi

"$SIGN_FILE" sha256 "$KEY" "$DER" "$KO"
echo "[mok] signed $KO"
modinfo -F signer "$KO" 2>/dev/null | sed 's/^/[mok] signer: /' || true

if command -v mokutil >/dev/null 2>&1; then
  TEST_OUT=$(mokutil --test-key "$DER" 2>&1 || true)
  if printf '%s' "$TEST_OUT" | grep -qi "already enrolled"; then
    echo "[mok] key is enrolled"
  else
    echo "[mok] key is not enrolled yet: $DER"
    if [[ "$ENROLL" == "1" ]]; then
      MOK_PASS="${SPECTER_MOK_PASSWORD:-specter}"
      if printf '%s\n%s\n' "$MOK_PASS" "$MOK_PASS" | mokutil --import "$DER" >/dev/null 2>&1; then
        echo "[mok] enrollment queued — on next reboot choose 'Enroll MOK' (password: $MOK_PASS)"
      else
        echo "[mok] could not queue enrollment; run: sudo mokutil --import $DER" >&2
      fi
    else
      echo "[mok] enroll with: sudo mokutil --import $DER  (reboot, confirm in MOK Manager)"
    fi
  fi
fi
