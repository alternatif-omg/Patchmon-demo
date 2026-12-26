#!/usr/bin/env bash
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "[ERROR] Jalankan uninstaller sebagai root." >&2
  exit 1
fi

echo "==> Menghentikan dan menghapus unit systemd..."
systemctl disable --now patchmon-web.service 2>/dev/null || true
systemctl disable --now patchmon-scan.timer 2>/dev/null || true
systemctl disable --now patchmon-weekly-report.timer 2>/dev/null || true
rm -f /etc/systemd/system/patchmon-*.service /etc/systemd/system/patchmon-*.timer
systemctl daemon-reload

echo "==> Menghapus direktori aplikasi (/opt/patchmon) & cache..."
rm -rf /opt/patchmon /var/cache/patchmon

read -r -p "Hapus juga database & konfigurasi (/var/lib/patchmon & /etc/patchmon)? [y/N]: " ans
if [[ "${ans,,}" == "y" ]]; then
  rm -rf /var/lib/patchmon /etc/patchmon /var/log/patchmon
  userdel patchmon 2>/dev/null || true
  echo "Semua data & konfigurasi telah dihapus."
else
  echo "Database di /var/lib/patchmon dan config di /etc/patchmon dipertahankan."
fi
