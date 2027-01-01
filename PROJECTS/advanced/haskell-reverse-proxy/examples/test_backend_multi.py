#!/usr/bin/env python3
"""
©AngelaMos | 2026
test_backend_multi.py

Multi-instance test backend for Aenebris proxy load balancing

Accepts port number as command-line argument and puts it into every answer, so that
the client can see which server the balancer has picked. Otherwise it works like
test_backend.py, but it only measures the body of a POST and does not send it back.

Connects to:
  start_backends.sh - starts it on ports 8000, 8001 and 8002
  config-loadbalancing.yaml, config-sni.yaml - send their requests to these ports
"""

import json
import sys
from http.server import (
    BaseHTTPRequestHandler,
    HTTPServer,
)


class TestHandler(BaseHTTPRequestHandler):
    """
    Answers a request with JSON that names the port of this server
    """
    def do_GET(self):
        """
        Report healthy on /health and repeat the path on any other
        """
        if self.path == '/health':
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            response = {'status': 'healthy', 'port': self.server.server_port}
            self.wfile.write(json.dumps(response).encode())
            return

        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()

        response = {
            'message': f'Hello from backend on port {self.server.server_port}!',
            'port': self.server.server_port,
            'path': self.path,
            'method': 'GET'
        }
        self.wfile.write(json.dumps(response, indent = 2).encode())

    def do_POST(self):
        """
        Read the body and report its length
        """
        content_length = int(self.headers.get('Content-Length', 0))
        self.rfile.read(content_length)

        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()

        response = {
            'message': 'Received POST',
            'port': self.server.server_port,
            'path': self.path,
            'method': 'POST',
            'body_length': content_length
        }
        self.wfile.write(json.dumps(response, indent = 2).encode())

    def log_message(self, format, *args):
        """
        Print a log line with the port of this server in front
        """
        print(f"[BACKEND:{self.server.server_port}] {format % args}")


if __name__ == '__main__':
    if len(sys.argv) < 2:
        print("Usage: test_backend_multi.py <port>")
        sys.exit(1)

    port = int(sys.argv[1])
    server = HTTPServer(('localhost', port), TestHandler)
    print(f'Test backend running on http://localhost:{port}')
    server.serve_forever()
