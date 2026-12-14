#!/usr/bin/env python3
"""HTTPS test server for AuthClient: starts it with a self-signed certificate, runs
`ArsPandCoreTests --https 127.0.0.1:<port> <server.pem>` against it and checks what the server received.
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
syncs = []          # (username, etag, seller) of every sync
seen_ids = []       # ids of every notices/seen
ticks = {}
seen_calls = {"seenbad": 0}
lock = threading.Lock()

SYNC = "/api/client/v1/sync"
SEEN = "/api/client/v1/notices/seen"
ETAG = "v1-0123456789abcdef"


def data_for(user, etag):
    """The 200 answer for a known user: the etag decides whether settings, configs and notices are present."""
    now = int(time.time())
    with lock:
        ticks[user] = ticks.get(user, 0) + 1
        count = ticks[user]
    data = {"etag": ETAG, "serverTime": now, "changed": etag != ETAG,
            "account": {"username": user, "enable": True, "sharedUsers": 1,
                        "profiles": [{"id": 1, "profileId": 7, "name": "Plan", "nameForUsers": "Gold", "status": "active",
                                      "remainingSeconds": 100000 - count, "totalRemaining": 5000000000, "totalLimit": 9000000000}]}}
    if data["changed"]:
        data["settings"] = {"dns": "1.1.1.1", "refreshIntervalSeconds": 1800}
        data["configs"] = [
            {"id": 3, "name": "Berlin", "host": "de1.example.com", "port": 443, "country": "DE", "protocol": "tls",
             "sni": "cdn.example.com", "header": "R0VUIC8gSFRUUC8xLjENCg0K", "udpOverTcp": True, "minTunnels": 2, "maxTunnels": 8},
            {"id": 4, "name": "Plain", "host": "10.0.0.1", "port": 8080, "country": "", "protocol": "tcp", "sni": "",
             "header": "", "udpOverTcp": False, "minTunnels": 1, "maxTunnels": 1},
            {"id": 5, "name": "Unusable", "host": "x.example.com", "port": 0, "protocol": "tcp"},      # port 0: skipped by the client
            {"id": 6, "name": "Unknown transport", "host": "y.example.com", "port": 1, "protocol": "quic"}]
        data["notices"] = [
            {"id": 12, "title": "Welcome", "body": "**Hello** see [x](https://t.me/x)", "format": "markdown", "direction": "auto", "maxViews": 3, "endsAt": 0},
            {"id": 11, "title": "Old", "body": "ended", "format": "markdown", "direction": "rtl", "maxViews": 0, "endsAt": now - 60},
            {"id": 10, "title": "", "body": "first", "format": "markdown", "direction": "ltr", "maxViews": 0, "endsAt": now + 3600}]
    return data


def error(status, code, text):
    return status, {"ok": False, "error": text, "code": code}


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
        path = self.path
        prefix = "/account" if path.startswith("/account/") else ""
        if path[len(prefix):] not in (SYNC, SEEN):
            problems.append("unexpected path %r" % path)
        try:
            body = json.loads(raw.decode("utf-8"))
            user, password = body["username"], body["password"]
        except Exception as exc:
            problems.append("bad request body %r: %s" % (raw, exc))
            user = password = None

        text = None
        status, answer = 200, None
        if path.endswith(SEEN):
            ids = body.get("ids", [])
            with lock:
                if user == "seenbad":
                    seen_calls["seenbad"] += 1
                fail = user == "seenbad" and seen_calls["seenbad"] == 1
                if not fail:
                    seen_ids.append(list(ids))
            status, answer = (500, {"ok": False, "error": "later", "code": "internal"}) if fail else (200, {"ok": True, "data": {"counted": len(ids)}})
        else:
            syncs.append((user, body.get("etag"), body.get("seller")))
            if user == "slow":
                time.sleep(5)
                answer = {"ok": True, "data": data_for("slow", "")}
            elif user == "broken":
                status, text = 500, "oops"
            elif user == "portal":
                text = "<html>sign in to the wifi</html>"
            elif user == "nodata":
                answer = {"ok": True}
            elif user == "bad":
                status, answer = error(400, "bad_request", "Missing field")
            elif user == "disabled":
                status, answer = error(403, "account_disabled", "Your account is switched off")
            elif user == "many":
                status, answer = error(429, "too_many_attempts", "Wait a few minutes")
            elif user == "dup" and body.get("seller") != "shopa":
                status, answer = error(409, "seller_required", "Several sellers have this username: enter the name of your seller")
            elif password == "wrong":
                status, answer = error(401, "invalid_credentials", "Wrong username or password")
            elif user == "weird401":
                status, answer = error(401, "something_else", "Unexpected")
            elif user in ("alice", "dup", "tick", "seenbad"):
                answer = {"ok": True, "data": data_for(user, body.get("etag", ""))}
                if user == "alice":
                    answer["data"]["echoPassword"] = password
            else:
                status, answer = error(401, "invalid_credentials", "Wrong username or password")

        payload = text.encode() if text is not None else json.dumps(answer).encode()
        try:
            self.send_response(status)
            self.send_header("Content-Type", "text/plain" if text is not None else "application/json")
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
        # One self-signed certificate (a config file: works with OpenSSL and LibreSSL alike); it is also the CA file
        # of the client: a self-signed certificate is its own trust anchor.
        with open(work + "/cert.cnf", "w") as handle:
            handle.write("[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=localhost\n"
                         "[ext]\nsubjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=critical,CA:TRUE\n"
                         "keyUsage=digitalSignature,keyCertSign\n")
        run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-sha256", "-nodes", "-keyout", work + "/server.key",
             "-out", work + "/server.pem", "-days", "2", "-config", work + "/cert.cnf"])

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(work + "/server.pem", work + "/server.key")
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        server.daemon_threads = True
        server.socket = context.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        port = server.server_address[1]

        result = subprocess.run([tests, "--https", "127.0.0.1:%d" % port, work + "/server.pem"], timeout=120)
        server.shutdown()
        if problems:
            print("server side problems:", *problems, sep="\n  ")
        print("requests received by the server: %d (%d sync, %d seen)" % (len(received), len(syncs), len(seen_ids)))
        # what only the server can see
        if ("alice", ETAG, None) not in syncs:
            problems.append("the client never sent the etag it held")
        if ("dup", None, "shopa") not in syncs:
            problems.append("the client never sent the seller")
        if not any(12 in ids for ids in seen_ids):
            problems.append("notices/seen never received notice 12")
        return 1 if result.returncode or problems or not received else 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


sys.exit(main())
