# Import standard-library components for a small authenticated HTTP proxy.
import hmac
import http.client
import json
import os
import re
import socket
import stat
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

# Keep the target fixed; callers cannot select a container or Docker command.
TARGET_CONTAINER = "sre-postgres"
APPROVED_ACTION = "restart_postgres_container"
DOCKER_SOCKET_PATH = Path(os.getenv("DOCKER_SOCKET_PATH", "/var/run/docker.sock"))
PROXY_TOKEN = os.getenv("DOCKER_RESTART_PROXY_TOKEN", "").strip()
MAX_BODY_BYTES = 4096


class UnixSocketHTTPConnection(http.client.HTTPConnection):
    # Connect the HTTP client directly to the Docker Engine Unix socket.
    def __init__(self, socket_path: Path, timeout: int = 50):
        super().__init__("localhost", timeout=timeout)
        self.socket_path = str(socket_path)

    def connect(self):
        # Open only the configured Unix socket; no TCP Docker API is exposed.
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.socket_path)


class RestartProxyHandler(BaseHTTPRequestHandler):
    # Avoid publishing a detailed server banner.
    server_version = "SRE-Restart-Proxy"
    sys_version = ""

    def _send_json(self, status: int, payload: dict):
        # Return a small JSON response to the FastAPI caller.
        encoded = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(encoded)

    def _authorized(self) -> bool:
        # Compare bearer credentials in constant time.
        supplied = self.headers.get("Authorization", "")
        expected = f"Bearer {PROXY_TOKEN}"
        return bool(PROXY_TOKEN) and hmac.compare_digest(supplied, expected)

    def do_GET(self):
        # Expose only a non-sensitive health check for Docker Compose.
        if urlsplit(self.path).path != "/healthz":
            self._send_json(404, {"error": "Not found"})
            return
        try:
            socket_mode = DOCKER_SOCKET_PATH.stat().st_mode
            socket_ready = stat.S_ISSOCK(socket_mode)
        except OSError:
            socket_ready = False
        if not socket_ready:
            self._send_json(503, {"status": "unavailable", "reason": "Docker socket is unavailable"})
            return
        self._send_json(200, {"status": "ok"})

    def do_POST(self):
        # Reject every route except this one fixed restart operation.
        if self.path != "/restart-postgres":
            self._send_json(404, {"error": "Not found"})
            return
        if not self._authorized():
            self._send_json(401, {"error": "Unauthorized"})
            return

        # Validate a tiny fixed payload; never accept arbitrary Docker API paths or commands.
        try:
            content_length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(400, {"error": "Invalid content length"})
            return
        if content_length < 1 or content_length > MAX_BODY_BYTES:
            self._send_json(413, {"error": "Invalid request body size"})
            return
        try:
            payload = json.loads(self.rfile.read(content_length).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(400, {"error": "Invalid JSON body"})
            return
        if (
            not isinstance(payload, dict)
            or set(payload) != {"incident_id", "approved_action"}
            or not isinstance(payload.get("incident_id"), int)
            or isinstance(payload.get("incident_id"), bool)
            or payload.get("incident_id") < 1
            or payload.get("approved_action") != APPROVED_ACTION
        ):
            self._send_json(403, {"error": "Only the approved PostgreSQL restart action is permitted"})
            return

        # Forward exactly one fixed Docker Engine API request over the socket.
        connection = UnixSocketHTTPConnection(DOCKER_SOCKET_PATH, timeout=50)
        try:
            # Read the daemon's advertised API version instead of pinning an obsolete version.
            connection.request("GET", "/version")
            version_response = connection.getresponse()
            version_body = version_response.read().decode("utf-8", errors="replace")
            if version_response.status != 200:
                self._send_json(502, {
                    "execution_status": "Uncertain",
                    "container": TARGET_CONTAINER,
                    "error": "Docker Engine version negotiation failed",
                    "docker_status": version_response.status,
                })
                return
            daemon_version = json.loads(version_body)
            api_version = str(daemon_version.get("ApiVersion", ""))
            if not re.fullmatch(r"\d+\.\d+", api_version):
                self._send_json(502, {
                    "execution_status": "Uncertain",
                    "container": TARGET_CONTAINER,
                    "error": "Docker Engine returned an invalid API version",
                })
                return
            docker_path = (
                f"/v{api_version}/containers/{TARGET_CONTAINER}/restart?t=45"
            )
            connection.request("POST", docker_path, body=b"", headers={"Content-Length": "0"})
            docker_response = connection.getresponse()
            docker_output = docker_response.read().decode("utf-8", errors="replace")[:2000]
            if docker_response.status != 204:
                self._send_json(502, {
                    "execution_status": "Uncertain",
                    "container": TARGET_CONTAINER,
                    "docker_status": docker_response.status,
                    "docker_output": docker_output,
                    "error": "Docker Engine did not confirm the restart with HTTP 204",
                })
                return
            self._send_json(200, {
                "execution_status": "Executed",
                "container": TARGET_CONTAINER,
                "docker_status": docker_response.status,
                "docker_output": docker_output or "Docker Engine confirmed the restart.",
            })
        except (OSError, http.client.HTTPException, socket.timeout, ValueError) as error:
            # The daemon may have accepted the request before a transport failure.
            self._send_json(502, {
                "execution_status": "Uncertain",
                "container": TARGET_CONTAINER,
                "error": str(error)[:500],
            })
        finally:
            connection.close()

    def do_PUT(self):
        self._send_json(405, {"error": "Method not allowed"})

    def do_PATCH(self):
        self._send_json(405, {"error": "Method not allowed"})

    def do_DELETE(self):
        self._send_json(405, {"error": "Method not allowed"})

    def log_message(self, format_string, *args):
        # Keep basic access logs without printing request credentials or payloads.
        print("Docker restart proxy: " + format_string % args, flush=True)


def main():
    # Fail closed when the dedicated proxy credential is missing.
    if not PROXY_TOKEN:
        raise SystemExit("DOCKER_RESTART_PROXY_TOKEN must be configured")
    host = os.getenv("DOCKER_RESTART_PROXY_HOST", "0.0.0.0")
    port = int(os.getenv("DOCKER_RESTART_PROXY_PORT", "2375"))
    server = ThreadingHTTPServer((host, port), RestartProxyHandler)
    print(f"Restricted PostgreSQL restart proxy listening on {host}:{port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
