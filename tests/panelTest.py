#!/usr/bin/env python3
"""Black-box test of the web panel of ArsPandServer: login and its protections, the API, the live list over the WebSocket,
disconnect, the settings file (command line wins, secrets never leave the server), password change and restart.

usage: panelTest.py <path of ArsPandServer>
"""
import base64
import http.client
import json
import os
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import authpacket as lp

failures = []


def check(condition, text):
    if not condition:
        failures.append(text)
        print("FAIL:", text)


def free_port():
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    return port


def wait_for(port, timeout=10.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), 0.5).close()
            return True
        except OSError:
            time.sleep(0.05)
    return False


class Panel:
    def __init__(self, port):
        self.port = port
        self.cookie = ""

    def call(self, method, path, fields=None, header=True, cookie=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        headers = {}
        if method == "POST" and header:
            headers["X-Requested-With"] = "arspand"
        used = self.cookie if cookie is None else cookie
        if used:
            headers["Cookie"] = used
        body = urllib.parse.urlencode(fields) if fields is not None else ("" if method == "POST" else None)
        connection.request(method, path, body, headers)
        response = connection.getresponse()
        data = response.read()
        result = response.status, dict((k.lower(), v) for k, v in response.getheaders()), data
        connection.close()
        return result

    def json(self, method, path, fields=None):
        status, _, data = self.call(method, path, fields)
        return status, json.loads(data) if data.startswith(b"{") else None

    def login(self, user, password):
        status, headers, _ = self.call("POST", "/api/login", [("username", user), ("password", password)])
        if status == 200:
            self.cookie = headers["set-cookie"].split(";")[0]
        return status, headers


class WebSocket:
    def __init__(self, port, cookie, origin=None):
        self.sock = socket.create_connection(("127.0.0.1", port), 5)
        request = ("GET /api/live HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                   "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: %s\r\n" % (port, base64.b64encode(os.urandom(16)).decode()))
        if cookie:
            request += "Cookie: %s\r\n" % cookie
        if origin:
            request += "Origin: %s\r\n" % origin
        self.sock.sendall((request + "\r\n").encode())
        self.buffer = b""
        while b"\r\n\r\n" not in self.buffer:
            chunk = self.sock.recv(4096)
            if not chunk:
                break
            self.buffer += chunk
        head, _, self.buffer = self.buffer.partition(b"\r\n\r\n")
        self.status = int(head.split()[1]) if head else 0

    def read(self, count):
        while len(self.buffer) < count:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise OSError("closed")
            self.buffer += chunk
        data, self.buffer = self.buffer[:count], self.buffer[count:]
        return data

    def message(self):
        self.sock.settimeout(5)
        while True:
            first, second = self.read(2)
            length = second & 127
            if length == 126:
                length = struct.unpack("!H", self.read(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self.read(8))[0]
            payload = self.read(length)
            if first & 15 == 1:
                return json.loads(payload)


def tunnel(port, user, password, device):
    sock = socket.create_connection(("127.0.0.1", port), 5)
    sock.sendall(b"SSH / HTTP/1.1\r\nUpgrade: websocket\r\n\r\n")
    data = b""
    sock.settimeout(5)
    while b"\r\n\r\n" not in data:
        data += sock.recv(4096)
    sock.sendall(lp.request(user, password, device))
    data = b""
    while lp.decode_response(data) is None if data else True:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
    return sock, lp.decode_response(data) if data else None


def closed(sock, timeout=5.0):
    sock.settimeout(timeout)
    try:
        while sock.recv(4096):
            pass
        return True
    except socket.timeout:
        return False
    except OSError:
        return True


def main():
    binary = os.path.abspath(sys.argv[1])
    work = tempfile.mkdtemp()
    config = os.path.join(work, "server.conf")
    port, panel_port, taken = free_port(), free_port(), free_port()
    with open(config, "w") as f:
        f.write("# test\nuser = alice:old secret \npanel = 127.0.0.1:%d\nsession-linger = 0\n" % panel_port)
    log = open(os.path.join(work, "log"), "w+")
    command = [binary, "--config", config, "--listen", "127.0.0.1:%d" % port]
    server = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
    try:
        run(work, config, port, panel_port, taken)
    finally:
        server.send_signal(signal.SIGTERM)
        try:
            server.wait(10)
        except subprocess.TimeoutExpired:
            server.kill()
            check(False, "the server did not stop")
        log.seek(0)
        output = log.read()
        for secret in ("old secret", "new-panel-password", "zq9-wrong", "radius-zq9"):
            check(secret not in output, "a secret was logged: " + secret)
        check(server.returncode == 0, "exit code %s" % server.returncode)
        if failures:
            print(output)
        shutil.rmtree(work)
    if failures:
        print("%d check(s) failed" % len(failures))
        return 1
    print("ArsPandServer panel: all checks passed")
    return 0


def run(work, config, port, panel_port, taken):
    check(wait_for(port) and wait_for(panel_port), "the server does not listen")
    panel = Panel(panel_port)

    # the generated password, readable by the owner only
    secret_file = config + ".panel-password"
    check(os.stat(secret_file).st_mode & 0o777 == 0o600 and os.stat(config).st_mode & 0o777 == 0o600, "modes of the files")
    password = open(secret_file).read().strip()
    check(len(password) == 20 and "panel-password-hash = pbkdf2$" in open(config).read(), "generated password")

    # static files, nothing else
    status, headers, data = panel.call("GET", "/")
    check(status == 200 and b"vue/main.js" in data, "index page %s" % status)
    check("content-security-policy" in headers, "no CSP")
    check(panel.call("GET", "/vue/main.js")[0] == 200, "main.js")
    for path in ("/../server.conf", "/%2e%2e/server.conf", "/.none", "/auth/", "/resource/x", "/res/"):
        status, _, data = panel.call("GET", path)
        check(b"alice" not in data and (status != 200 or path == "/res/" and False), "%s answered %s" % (path, status))

    # nothing without a login
    for method, path in (("GET", "/api/me"), ("GET", "/api/state"), ("GET", "/api/settings"), ("POST", "/api/restart"),
                         ("POST", "/api/settings"), ("POST", "/api/disconnect"), ("POST", "/api/password")):
        check(panel.call(method, path)[0] == 401, "%s %s without a login" % (method, path))
    check(panel.call("GET", "/api/state", cookie="arspandPanel=0123")[0] == 401, "a made-up cookie")
    check(WebSocket(panel_port, "").status == 401, "WebSocket without a login")
    check(panel.call("POST", "/api/login", [("username", "admin"), ("password", password)], header=False)[0] == 403, "POST without the header")
    check(panel.login("admin", "zq9-wrong")[0] == 403, "wrong password")
    check(panel.login("root", password)[0] == 403, "wrong name")
    status, headers = panel.login("admin", password)
    check(status == 200, "login %s" % status)
    attributes = headers.get("set-cookie", "")
    check("HttpOnly" in attributes and "SameSite=Strict" in attributes, "cookie attributes: " + attributes)

    status, state = panel.json("GET", "/api/state")
    check(status == 200 and state["sessions"] == [] and state["overview"]["radius"] is None, "empty state %s" % state)

    # the live list
    check(WebSocket(panel_port, panel.cookie, "http://evil.example").status != 101, "WebSocket of another site")
    live = WebSocket(panel_port, panel.cookie, "http://127.0.0.1:%d" % panel_port)
    check(live.status == 101, "WebSocket %s" % live.status)
    live.message()
    device = bytes([9, 8, 7, 6, 5, 4, 3, 2])
    first, answer = tunnel(port, "alice", "old secret ", device)
    check(answer is True, "tunnel accepted (password with blanks from the file)")
    second, _ = tunnel(port, "alice", "old secret ", device)
    for _ in range(5):
        state = live.message()
        if state["sessions"] and state["sessions"][0]["tunnels"] == 2:
            break
    sessions = state["sessions"]
    check(len(sessions) == 1 and sessions[0]["username"] == "alice" and sessions[0]["device"] == "0908070605040302"
          and sessions[0]["tunnels"] == 2 and state["overview"]["users"] == 1 and state["overview"]["tunnels"] == 2, "live list %s" % state)
    status, _ = panel.json("POST", "/api/disconnect", [("id", sessions[0]["id"])])
    check(status == 200, "disconnect %s" % status)
    check(closed(first) and closed(second), "the tunnels were not closed")
    check(panel.json("POST", "/api/disconnect", [("id", 999)])[0] == 404, "disconnect of an unknown session")

    # settings
    status, data = panel.json("GET", "/api/settings")
    settings = {s["key"]: s for s in data["settings"]}
    check(status == 200 and not data["restartNeeded"], "settings %s" % data.get("restartNeeded"))
    check(settings["listen"]["locked"] and settings["listen"]["value"] == "127.0.0.1:%d" % port, "command line is locked")
    check(settings["user"]["value"] == ["alice"], "user names only: %s" % settings["user"])
    check("old secret" not in json.dumps(data) and "pbkdf2" not in json.dumps(data), "a secret left the server")

    before = open(config).read()
    for fields, why in (([("listen", "0.0.0.0:1")], "a locked setting"), ([("threads", "x")], "not a number"),
                        ([("nope", "1")], "unknown key"), ([("panel-password-hash", "x")], "the hash"),
                        ([("tls-name", "a\nuser = eve:x")], "a line break"), ([("radius-server", "127.0.0.1")], "RADIUS without secret"),
                        ([("tls-cert", "/nonexistent"), ("tls-key", "/nonexistent")], "unreadable certificate"),
                        ([("panel", "127.0.0.1:%d" % port)], "the port of the tunnels")):
        status, answer = panel.json("POST", "/api/settings", fields)
        check(status == 400 and answer["error"], "accepted: %s (%s)" % (why, status))
    check(open(config).read() == before, "a refused change touched the file")

    status, _ = panel.json("POST", "/api/settings", [("user", ""), ("user", "alice:"), ("user", "bob:pw two"), ("session-linger", "7"),
                                                     ("udp", "false"), ("radius-secret", "")])
    check(status == 200, "save %s" % status)
    text = open(config).read()
    check("user = alice:old secret \n" in text and "user = bob:pw two\n" in text and "session-linger = 7\n" in text
          and "udp = false\n" in text and "panel-password-hash" in text and "listen" not in text, "saved file:\n" + text)
    check(panel.json("GET", "/api/settings")[1]["restartNeeded"], "restart needed")
    check(tunnel(port, "bob", "pw two", device)[1] is False, "the new user works before the restart")

    # password
    check(panel.json("POST", "/api/password", [("current", "zq9-wrong"), ("password", "new-panel-password")])[0] == 403, "wrong current password")
    check(panel.json("POST", "/api/password", [("current", password), ("password", "short")])[0] == 400, "short password")
    other = Panel(panel_port)
    other.login("admin", password)
    check(panel.json("POST", "/api/password", [("current", password), ("password", "new-panel-password")])[0] == 200, "password change")
    check(not os.path.exists(secret_file), "the generated password file stays")
    check(other.call("GET", "/api/me")[0] == 401 and panel.call("GET", "/api/me")[0] == 200, "other logins end")

    # restart: the new settings are in use, logins are gone
    check(panel.json("POST", "/api/restart", [])[0] == 200, "restart")
    time.sleep(2.0)
    check(wait_for(port) and wait_for(panel_port), "not listening after the restart")
    check(panel.call("GET", "/api/me")[0] == 401, "a login survived the restart")
    check(tunnel(port, "bob", "pw two", device)[1] is True, "the new user after the restart")
    check(panel.login("admin", "new-panel-password")[0] == 200, "new password after the restart")

    # settings that cannot work: the previous file comes back
    blocker = socket.socket()
    blocker.bind(("127.0.0.1", taken))
    blocker.listen()
    good = open(config).read()
    check(panel.json("POST", "/api/settings", [("panel", "127.0.0.1:%d" % taken)])[0] == 200, "save of a taken port")
    panel.json("POST", "/api/restart", [])
    time.sleep(3.0)
    check(wait_for(port) and wait_for(panel_port), "not listening after a failed restart")
    check(open(config).read() == good, "the previous settings were not restored")
    blocker.close()

    # logout, then too many wrong passwords
    panel.login("admin", "new-panel-password")
    check(panel.call("POST", "/api/logout")[0] == 200 and panel.call("GET", "/api/me")[0] == 401, "logout")
    codes = [panel.login("admin", "zq9-wrong")[0] for _ in range(7)]
    check(codes[:5] == [403] * 5 and codes[5:] == [429] * 2, "brute force: %s" % codes)
    check(panel.login("admin", "new-panel-password")[0] == 429, "locked even with the right password")


sys.exit(main())
