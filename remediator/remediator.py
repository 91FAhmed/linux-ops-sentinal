import json
import os
import subprocess
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

INCIDENT_DIR = Path("/var/log/ops-sentinel/incidents")
MTTR_LOG = Path("/var/log/ops-sentinel/mttr.jsonl")
COOLDOWN_SEC = int(os.getenv("COOLDOWN_SEC", "180"))
DRY_RUN = os.getenv("DRY_RUN", "false").lower() == "true"

LAST_ACTION = {}
ACTIVE_INCIDENTS = {}

ALLOWLIST = {
    "AppDown": [
        ["sudo", "/usr/bin/rm", "-f", "/var/lib/ops-app/force_unhealthy"],
        ["sudo", "/usr/bin/systemctl", "restart", "ops-app"],
        ["sudo", "/usr/bin/systemctl", "restart", "nginx"],
    ],
    "DiskSpaceCritical": [
        ["sudo", "/usr/local/sbin/ops-clean-disk.sh"],
    ],
}


def run_cmd(cmd, timeout=10):
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return res.returncode, (res.stdout + res.stderr).strip()
    except Exception as exc:
        return 1, f"ERROR: {exc}"


def build_triage_text(alertname, summary, description):
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    checks = [
        ("DISK SPACE", ["df", "-h", "/"]),
        ("DISK INODES", ["df", "-i", "/"]),
        ("MEMORY", ["free", "-m"]),
        ("TOP CPU PROCESSES", ["ps", "-eo", "pid,comm,%cpu,%mem", "--sort=-%cpu"]),
        ("LISTENING PORTS", ["ss", "-tln"]),
        ("OPS-APP LOGS (LAST 25)", ["journalctl", "-u", "ops-app", "-n", "25", "--no-pager"]),
    ]
    lines = [
        f"=== INCIDENT TRIAGE: {alertname} ===",
        f"Timestamp (UTC): {ts}",
        f"Summary: {summary}",
        f"Description: {description}",
        "",
    ]
    for title, cmd in checks:
        _, out = run_cmd(cmd)
        if title == "TOP CPU PROCESSES":
            out = "\n".join(out.splitlines()[:10])
        lines.append(f"--- {title} ---\n{out}\n")
    return ts, "\n".join(lines)


def write_report(ts, alertname, content):
    report_path = INCIDENT_DIR / f"{ts}_{alertname}.log"
    try:
        report_path.write_text(content, encoding="utf-8")
        return str(report_path)
    except OSError as exc:
        print(f"[WARN] Could not write triage report ({exc}); logging to journald instead.", flush=True)
        return f"journald-fallback ({exc})"


def remediate(alertname):
    now = time.time()
    if alertname not in ALLOWLIST:
        return "ACTION: Triage-only alert (no automated kill/restart). Escalated for review."

    last = LAST_ACTION.get(alertname, 0)
    if now - last < COOLDOWN_SEC:
        remaining = int(COOLDOWN_SEC - (now - last))
        return f"ACTION: Cooldown active ({remaining}s remaining). Skipped to prevent restart loop."

    LAST_ACTION[alertname] = now
    results = []
    for cmd in ALLOWLIST[alertname]:
        if DRY_RUN:
            results.append(f"[DRY-RUN] Would run: {' '.join(cmd)}")
        else:
            rc, out = run_cmd(cmd, timeout=20)
            results.append(f"cmd={' '.join(cmd)} rc={rc} out={out}")
    return "\n".join(results)


class WebhookHandler(BaseHTTPRequestHandler):
    def _send(self, code, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/health":
            self._send(200, {"status": "ok", "dry_run": DRY_RUN, "cooldown_sec": COOLDOWN_SEC})
            return
        self._send(404, {"error": "not_found"})

    def do_POST(self):
        if self.path != "/alert":
            self._send(404, {"error": "not_found"})
            return

        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length)
        try:
            payload = json.loads(raw.decode("utf-8"))
        except json.JSONDecodeError:
            self._send(400, {"error": "invalid_json"})
            return

        handled = []
        for alert in payload.get("alerts", []):
            status = alert.get("status", "unknown")
            labels = alert.get("labels", {})
            annotations = alert.get("annotations", {})
            alertname = labels.get("alertname", "UnknownAlert")
            summary = annotations.get("summary", "")
            description = annotations.get("description", "")

            if status == "firing":
                ACTIVE_INCIDENTS.setdefault(alertname, time.time())
                # Collect triage in memory BEFORE remediation so we capture pre-fix state
                ts, triage_text = build_triage_text(alertname, summary, description)
                # Run remediation BEFORE writing to disk so ENOSPC cannot block DiskSpaceCritical
                action = remediate(alertname)
                report_ref = write_report(ts, alertname, f"{triage_text}\n--- REMEDIATION ---\n{action}\n")
                print(f"[FIRING] {alertname} -> report={report_ref} | {action}", flush=True)
                handled.append({"alert": alertname, "status": "firing", "report": report_ref})

            elif status == "resolved":
                started = ACTIVE_INCIDENTS.pop(alertname, None)
                mttr = round(time.time() - started, 1) if started else None
                entry = {
                    "resolved_at": datetime.now(timezone.utc).isoformat(),
                    "alertname": alertname,
                    "mttr_sec": mttr,
                }
                try:
                    with MTTR_LOG.open("a", encoding="utf-8") as f:
                        f.write(json.dumps(entry) + "\n")
                except OSError as exc:
                    print(f"[WARN] Could not append MTTR log: {exc}", flush=True)
                print(f"[RESOLVED] {alertname} -> mttr_sec={mttr}", flush=True)
                handled.append(entry)

        self._send(200, {"handled": handled})

    def log_message(self, fmt, *args):
        pass


if __name__ == "__main__":
    INCIDENT_DIR.mkdir(parents=True, exist_ok=True)
    server = ThreadingHTTPServer(("127.0.0.1", 9101), WebhookHandler)
    print("ops-remediator listening on 127.0.0.1:9101", flush=True)
    server.serve_forever()
