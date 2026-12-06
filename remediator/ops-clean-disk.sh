#!/usr/bin/env bash
set -euo pipefail
rm -f /var/tmp/ops-chaos/*.blob
journalctl --vacuum-size=50M >/dev/null 2>&1 || true
echo "Cleaned /var/tmp/ops-chaos and vacuumed journald"
