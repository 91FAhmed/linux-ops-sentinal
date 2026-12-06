# Self-Healing Linux Ops & Observability Stack

An observability-driven, guardrailed self-healing operations stack on an Ubuntu VM (`ops-target`), engineered to demonstrate Linux hardening, `systemd` isolation, Prometheus/Alertmanager/Grafana telemetry, and automated incident triage and recovery.

## Architecture

- **Reverse Proxy & App:** Nginx (`:80`) forwarding to a Python `ThreadingHTTPServer` service (`127.0.0.1:8000`) running as non-root user `opsapp` under a `systemd` unit (`MemoryMax=128M`, `CPUQuota=50%`, `ProtectSystem=strict`, `NoNewPrivileges=yes`).
- **Observability Stack (Docker Compose):** Node Exporter (`127.0.0.1:9100`), Blackbox Exporter (`127.0.0.1:9115`), Prometheus (`127.0.0.1:9090`), Alertmanager (`127.0.0.1:9093`), and auto-provisioned Grafana (`:3000`).
- **Self-Healing Webhook (`127.0.0.1:9101`):** Python service running as `opsremediator` (`systemd-journal` group), capturing triage snapshots (`df`, `free`, `ps`, `ss`, `journalctl`), enforcing a `180s` cooldown and scoped `sudoers` allowlist, and recording recovery durations to `mttr.jsonl`.
- **Host Hardening:** Key-only SSH (`00-hardening.conf` ordered ahead of `50-cloud-init.conf`), `ufw` default-deny incoming (`22`, `80`, `3000` permitted), and least-privilege `sudoers` entries.

## Chaos Testing & MTTR

| Alert | Fault Injection | Automated Response & Guardrail | Recorded MTTR |
| :--- | :--- | :--- | :--- |
| **`AppDown`** | Flag `/var/lib/ops-app/force_unhealthy` returning HTTP `500` on `/health` | Removes flag, restarts `ops-app` and `nginx` via allowlisted `sudo` | `30.0s` |
| **`DiskSpaceCritical`** | `fallocate` pushing root `/` past `85%` | Runs `/usr/local/sbin/ops-clean-disk.sh` to remove chaos blobs & vacuum `journald` | Verified (`rc=0`) |
| **`HighCPUUsage`** | `stress-ng` CPU load (`>85%` sustained) | Captures CPU process triage; skips auto-kill (triage-only guardrail) | `30.0s` (post-load) |

## Real-World Issues Resolved

1. **SSH `PasswordAuthentication` Precedence:** OpenSSH applies first-match-wins across `/etc/ssh/sshd_config.d/*.conf`. Renaming `99-hardening.conf` to `00-hardening.conf` ensured `PasswordAuthentication no` overrode Ubuntu's `50-cloud-init.conf`.
2. **Disk-Full (`ENOSPC`) Deadlock:** Filling `/` to 100% caused triage file writes (`Errno 28`) to fail before cleanup ran. Reordered execution to collect triage in memory, run `DiskSpaceCritical` cleanup first, and fall back to `journald` on `OSError`.
3. **`systemd` `PrivateTmp` Namespace Isolation:** `PrivateTmp=yes` isolated `/var/tmp` inside `ops-remediator`'s mount namespace so cleanup missed host `/var/tmp/ops-chaos/*.blob`. Removing `PrivateTmp=yes` restored direct cleanup on the host path.
