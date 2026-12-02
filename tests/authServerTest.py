#!/usr/bin/env python3
"""HTTPS test server for AuthClient: starts it with a self-signed CA / certificate, runs
`ArsPandCoreTests --https localhost:<port> <ca.pem>` against it and checks what the server received.
usage: authServerTest.py <path to ArsPandCoreTests>"""
import json
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

received = []
problems = []


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length)
        received.append(raw)
        if self.headers.get("Content-Type") != "application/json":
            problems.append("Content-Type: %r" % self.headers.get("Content-Type"))
        try:
            body = json.loads(raw.decode("utf-8"))
            user, password = body["username"], body["password"]
        except Exception as error:
            problems.append("bad request body %r: %s" % (raw, error))
            user = password = None

        status, answer = 200, None
        if user == "slow":
            time.sleep(5)
            answer = {"authenticated": True}
        elif user == "broken":
            status, answer = 500, "oops"
        elif user == "alice" and password == "wrong":
            status, answer = 401, {"authenticated": False, "reason": "bad password"}
        elif user == "alice":
            answer = {"authenticated": True, "settings": {"dns": ["1.1.1.1", "8.8.8.8"], "mtu": 1400},
                      "configs": [{"id": 1, "name": "main"}], "echoPassword": password}
        else:
            status, answer = 401, {"authenticated": False}

        payload = answer.encode() if isinstance(answer, str) else json.dumps(answer).encode()
        try:
            self.send_response(status)
            self.send_header("Content-Type", "text/plain" if isinstance(answer, str) else "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
            pass


def run(command, **kwargs):
    subprocess.run(command, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **kwargs)


def main():
    if not shutil.which("openssl"):
        print("openssl not found: skipped")
        return 0
    tests = sys.argv[1]
    work = tempfile.mkdtemp()
    try:
        run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", work + "/ca.key", "-out", work + "/ca.pem",
             "-days", "2", "-subj", "/CN=Test CA", "-addext", "basicConstraints=critical,CA:TRUE"])
        run(["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", work + "/server.key", "-out", work + "/server.csr",
             "-subj", "/CN=localhost"])
        with open(work + "/ext.cnf", "w") as handle:
            handle.write("subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=CA:FALSE\n")
        run(["openssl", "x509", "-req", "-in", work + "/server.csr", "-CA", work + "/ca.pem", "-CAkey", work + "/ca.key",
             "-CAcreateserial", "-out", work + "/server.pem", "-days", "2", "-extfile", work + "/ext.cnf"])

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(work + "/server.pem", work + "/server.key")
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        server.daemon_threads = True
        server.socket = context.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        port = server.server_address[1]

        result = subprocess.run([tests, "--https", "localhost:%d" % port, work + "/ca.pem"], timeout=120)
        server.shutdown()
        if problems:
            print("server side problems:", *problems, sep="\n  ")
        print("requests received by the server: %d" % len(received))
        return 1 if result.returncode or problems or not received else 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


sys.exit(main())
