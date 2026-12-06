import json
import os
import socket
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

START_TIME = time.time()
FAIL_FLAG = "/var/lib/ops-app/force_unhealthy"

class OpsHandler(BaseHTTPRequestHandler):
    def _send(self, code, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/health":
            if os.path.exists(FAIL_FLAG):
                self._send(500, {"status": "unhealthy", "reason": "fault_injected"})
                return
            self._send(200, {"status": "healthy", "uptime_sec": round(time.time() - START_TIME, 1)})
        elif self.path == "/":
            self._send(200, {"service": "linux-ops-sentinel", "host": socket.gethostname()})
        else:
            self._send(404, {"error": "not_found"})

    def log_message(self, fmt, *args):
        print(f"{self.address_string()} - {fmt % args}", flush=True)

if __name__ == "__main__":
    server = ThreadingHTTPServer(("127.0.0.1", 8000), OpsHandler)
    print("ops-app listening on 127.0.0.1:8000", flush=True)
    server.serve_forever()
