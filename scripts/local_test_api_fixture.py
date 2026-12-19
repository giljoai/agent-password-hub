"""Local loopback test API fixture (synthetic data only).

Usage:
    .venv/bin/python scripts/local_test_api_fixture.py --port 8765

Binds 127.0.0.1 only. Echoes a synthetic canary in the body and X-Echo header,
echoes the Authorization header in the body, and redirects /redirect elsewhere so
call_api redaction and redirect-refusal can be exercised.
"""

from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SYNTHETIC_CANARY = "SYNTH_LOCAL_API_CANARY_001122334455"


class Handler(BaseHTTPRequestHandler):
    def _handle(self) -> None:
        length = int(self.headers.get("Content-Length", "0") or 0)
        raw_body = self.rfile.read(length) if length else b""
        if self.path.startswith("/redirect"):
            self.send_response(302)
            self.send_header("Location", "http://example.invalid/elsewhere")
            self.end_headers()
            return
        payload = (
            f"canary={SYNTHETIC_CANARY} method={self.command} path={self.path} "
            f"authorization={self.headers.get('Authorization', '')} "
            f"body={raw_body.decode('utf-8', errors='replace')}"
        ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("X-Echo", f"token={SYNTHETIC_CANARY}")
        self.send_header("Set-Cookie", "synthetic=1")
        self.end_headers()
        self.wfile.write(payload)

    do_GET = _handle
    do_POST = _handle
    do_PUT = _handle
    do_DELETE = _handle

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"http://127.0.0.1:{server.server_address[1]}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
