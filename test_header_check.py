import contextlib
import io
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

import header_check

GOOD = {
    "Strict-Transport-Security": "max-age=31536000",
    "Content-Security-Policy": "default-src 'self'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=()",
}


def failed(headers, https=True):
    return {r["header"] for r in header_check.evaluate(headers, https) if not r["ok"]}


class EvaluateTests(unittest.TestCase):
    def test_all_good(self):
        self.assertEqual(failed(GOOD), set())

    def test_all_missing(self):
        self.assertEqual(failed({}), set(header_check.CHECKS))

    def test_names_are_case_insensitive(self):
        self.assertEqual(failed({k.lower(): v for k, v in GOOD.items()}), set())

    def test_hsts_zero_or_plain_http_fails(self):
        name = "Strict-Transport-Security"
        self.assertIn(name, failed({**GOOD, name: "max-age=0"}))
        self.assertIn(name, failed(GOOD, https=False))

    def test_frame_ancestors_replaces_x_frame_options(self):
        headers = {**GOOD, "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'"}
        del headers["X-Frame-Options"]
        self.assertEqual(failed(headers), set())

    def test_wrong_values_fail(self):
        headers = {**GOOD, "X-Content-Type-Options": "yes", "X-Frame-Options": "ALLOWALL"}
        self.assertEqual(failed(headers), {"X-Content-Type-Options", "X-Frame-Options"})


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(404 if self.path == "/missing" else 200)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        pass


class CommandTests(unittest.TestCase):
    def test_json_output_for_normal_and_error_pages(self):
        server = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            for path in ("/", "/missing"):
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    code = header_check.main([f"http://127.0.0.1:{server.server_port}{path}", "--json"])
                self.assertEqual(code, 1)
                self.assertEqual(json.loads(out.getvalue())["passed"], 1)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
