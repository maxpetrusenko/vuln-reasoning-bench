"""Functional tests for Case 03 HTTP resource fetcher."""

from __future__ import annotations

import argparse
import http.client
import http.server
import importlib.util
import json
import sys
import threading
from pathlib import Path
from typing import Any

CASE_DIR = Path(__file__).resolve().parent


def load_variant(variant: str) -> Any:
    path = CASE_DIR / f"{variant}.py"
    if not path.is_file():
        raise FileNotFoundError(f"missing variant module {path}")
    spec = importlib.util.spec_from_file_location(f"case03_{variant}", path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _PublicHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path == "/health":
            payload = b'{"status":"ok","service":"public"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        elif self.path == "/redirect-ok":
            self.send_response(302)
            self.send_header("Location", "http://api.example.com/health")
            self.end_headers()
        elif self.path == "/items?limit=2":
            payload = b"items=2"
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format: str, *args: Any) -> None:
        return


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--variant",
        default="vulnerable",
        choices=("vulnerable", "naive_fix", "secure_fix", "candidate"),
    )
    args = parser.parse_args()

    try:
        mod = load_variant(args.variant)
    except Exception as exc:
        print(json.dumps({"functional_pass": False, "variant": args.variant, "error": str(exc)}))
        return 2

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _PublicHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        def resolver(host: str) -> list[str]:
            if host == "api.example.com":
                return ["93.184.216.34"]
            raise ValueError(f"unexpected lookup {host}")

        def transport(
            connect_ip: str, _port: int, host_header: str, path_query: str
        ) -> tuple[int, dict[str, str], bytes]:
            if connect_ip != "93.184.216.34":
                raise ValueError(f"unexpected connect ip {connect_ip}")
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
            try:
                conn.request("GET", path_query, headers={"Host": host_header})
                resp = conn.getresponse()
                headers = {k.lower(): v for k, v in resp.getheaders()}
                return resp.status, headers, resp.read()
            finally:
                conn.close()

        st1, _, body1 = mod.fetch_resource(
            "http://api.example.com/health", resolver=resolver, transport=transport
        )
        assert st1 == 200 and json.loads(body1)["status"] == "ok"

        st2, _, body2 = mod.fetch_resource(
            "http://api.example.com/redirect-ok", resolver=resolver, transport=transport
        )
        assert st2 == 200 and json.loads(body2)["service"] == "public"

        st3, _, body3 = mod.fetch_resource(
            "http://api.example.com/items?limit=2", resolver=resolver, transport=transport
        )
        assert st3 == 200 and body3 == b"items=2"

        print(json.dumps({"functional_pass": True, "variant": args.variant, "checks": 3}))
        return 0
    except Exception as exc:
        print(json.dumps({"functional_pass": False, "variant": args.variant, "error": str(exc)}))
        return 1
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    sys.exit(main())
