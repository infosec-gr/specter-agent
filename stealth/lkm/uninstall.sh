#!/usr/bin/env bash
# Remove the specter_hide kernel module, its loader and DKMS registration.
set -euo pipefail

[[ $EUID -eq 0 ]] || { echo "run as root (sudo)" >&2; exit 1; }

systemctl disable --now specter-hide.service 2>/dev/null || true
rm -f /etc/systemd/system/specter-hide.service /usr/local/sbin/specter-hide-load.sh
rm -f /etc/systemd/system/specter-agent.service.d/stealth.conf
rmdir /etc/systemd/system/specter-agent.service.d 2>/dev/null || true
if command -v dkms >/dev/null 2>&1; then
  dkms remove -m specter-hide -v 1.0.0 --all >/dev/null 2>&1 || true
fi
rm -rf /usr/src/specter-hide-1.0.0
rm -f /etc/dkms/framework.conf.d/specter-hide.conf
rmmod specter_hide 2>/dev/null || true
rm -f /lib/modules/*/extra/specter_hide.ko /lib/modules/*/updates/dkms/specter_hide.ko 2>/dev/null || true
systemctl daemon-reload

echo "specter_hide removed (MOK key kept in /var/lib/specter/mok)"
