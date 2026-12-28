#!/usr/bin/env python3
import argparse
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CONTACT = """<!doctype html><html><head><title>Contact</title><link rel="stylesheet" href="/static/app.css"></head><body><h1>Contact the team</h1><form method="post" action="/api/submissions"><input name="email"><button>Send</button></form></body></html>
"""


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True

    def log_message(self, _format, *_args):
        pass

    def record(self, status):
        line = f'[origin] {self.client_address[0]} - "{self.command} {self.path} HTTP/1.1" {status} -\n'
        with open(self.server.log_path, "a", encoding="utf-8") as handle:
            handle.write(line)
            handle.flush()

    def send_body(self, status, content_type, body):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/contact":
            self.send_body(200, "text/html; charset=utf-8", CONTACT)
            self.record(200)
            return
        self.send_body(404, "text/plain; charset=utf-8", "not found\n")
        self.record(404)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        self.rfile.read(length)
        if self.path == "/api/submissions":
            body = json.dumps({"submission_id": "live-1", "recorded": True})
            self.send_body(201, "application/json", body)
            self.record(201)
            return
        self.send_body(404, "text/plain; charset=utf-8", "not found\n")
        self.record(404)


class Server(ThreadingHTTPServer):
    daemon_threads = True


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--log", required=True)
    args = parser.parse_args()
    server = Server(("127.0.0.1", args.port), Handler)
    server.log_path = args.log
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    sys.exit(main())
