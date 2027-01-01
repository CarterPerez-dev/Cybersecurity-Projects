#!/usr/bin/env python3
"""
©AngelaMos | 2026
test_backend.py

Simple test backend for Aenebris proxy

Answers on port 8000 with JSON that repeats what arrived: method and path, and for a
POST the body too. That shows what the proxy has passed on. It measures a body by its
Content-Length and does not look at Transfer-Encoding. The smuggling example in
01-CONCEPTS.md needs a server that does just that.

Connects to:
  config.yaml, config-https.yaml - have it as their only backend
  justfile - `just backend` runs it
"""

import json
from http.server import (
    BaseHTTPRequestHandler,
    HTTPServer,
)


class TestHandler(BaseHTTPRequestHandler):
    """
    Answers a request with JSON that says what arrived
    """
    def do_GET(self):
        """
        Report healthy on /health and repeat the path on any other
        """
        if self.path == '/health':
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            response = {'status': 'healthy'}
            self.wfile.write(json.dumps(response).encode())
            return

        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()

        response = {
            'message': 'Hello from test backend!',
            'path': self.path,
            'method': 'GET'
        }
        self.wfile.write(json.dumps(response, indent = 2).encode())

    def do_POST(self):
        """
        Repeat the body, as JSON if it is valid JSON and as text if not
        """
        content_length = int(self.headers.get('Content-Length', 0))
        body = self.rfile.read(content_length)

        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()

        try:
            body_json = json.loads(body.decode())
        except (json.JSONDecodeError, UnicodeDecodeError):
            body_json = body.decode('utf-8', errors = 'replace')

        response = {
            'message': 'Received POST',
            'path': self.path,
            'method': 'POST',
            'body_length': content_length,
            'body_received': body_json
        }
        self.wfile.write(json.dumps(response, indent = 2).encode())

    def log_message(self, format, *args):
        """
        Print a log line with the mark of the backend in front
        """
        print(f"[BACKEND] {format % args}")


if __name__ == '__main__':
    server = HTTPServer(('localhost', 8000), TestHandler)
    print('Test backend running on http://localhost:8000')
    server.serve_forever()
