#!/usr/bin/env python3
"""Tests the web panel of ArsPandServer as a black box: login, tunnels, users, settings, restart, account, certificates and the
command line recovery of the account. Clients connect to the tunnels that are made in the panel.

usage: panelTest.py <path of ArsPandServer>
"""
import base64
import http.client
import json
import os
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import authpacket as lp

failures = []
DEVICE = bytes([1, 2, 3, 4, 5, 6, 7, 8])
NEW_DEVICE = bytes([2, 2, 3, 4, 5, 6, 7, 8])      # what the app sends after the user connects again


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


def wait_port(port, timeout=15):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            return True
        except OSError:
            time.sleep(0.1)
    return False


def listens(port):
    try:
        socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
        return True
    except OSError:
        return False


class Panel:
    def __init__(self, port, path="/"):
        self.port, self.path, self.cookie = port, path, ""

    def request(self, method, url, fields=None, header=True, absolute=False):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        headers = {}
        body = None
        if method == "POST":
            body = urllib.parse.urlencode(fields or {})
            headers["Content-Type"] = "application/x-www-form-urlencoded"
            if header:
                headers["X-Requested-With"] = "arspand"
        if self.cookie:
            headers["Cookie"] = self.cookie
        connection.request(method, url if absolute else self.path + url, body, headers)
        answer = connection.getresponse()
        data = answer.read()
        cookie = answer.getheader("Set-Cookie")
        if cookie:
            self.cookie = cookie.split(";")[0]
        result = (answer.status, data, dict(answer.getheaders()))
        connection.close()
        return result

    def get(self, url):
        status, data, _ = self.request("GET", url)
        return status, json.loads(data) if status == 200 else None

    def post(self, url, **fields):
        status, data, _ = self.request("POST", url, fields)
        try:
            return status, json.loads(data)
        except ValueError:
            return status, None

    def login(self, user="admin", password="admin"):
        return self.post("api/login", username=user, password=password)[0]

    def state(self):
        return self.get("api/state")[1]


LAST_STATUS = [None]     # the status byte of the last login answer


def tunnel_login(port, user, password, tls=False, handshake=b"hello\r\n\r\n", expect=b"101", device=DEVICE):
    """connects, sends a handshake and the login. Returns (socket, accepted)"""
    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    if tls:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        sock = context.wrap_socket(sock)
    sock.sendall(handshake)
    data = b""
    while expect not in data:
        chunk = sock.recv(4096)
        if not chunk:
            return sock, False
        data += chunk
    time.sleep(0.1)
    sock.sendall(lp.request(user, password, device))
    sock.settimeout(5)
    data = b""
    while True:
        verdict = lp.decode_response(data) if data else None
        if verdict is not None:
            LAST_STATUS[0] = lp.parse_at(data, 0)[2][0]
        if verdict is not None:
            return sock, verdict
        try:
            chunk = sock.recv(4096)
        except OSError:
            return sock, False
        if not chunk:
            return sock, False
        data += chunk


def closed(sock, timeout=5):
    sock.settimeout(timeout)
    try:
        while True:
            if not sock.recv(4096):
                return True
    except socket.timeout:
        return False
    except OSError:
        return True


def run(binary, *args):
    return subprocess.run([binary, *args], capture_output=True, text=True, timeout=20)


def main():
    binary = os.path.abspath(sys.argv[1])
    directory = tempfile.mkdtemp(prefix="arspand-panel-test-")
    database = os.path.join(directory, "server.db")
    port, tunnel_port, second_port, moved_port = free_port(), free_port(), free_port(), free_port()

    # the command line: account recovery and panel settings, without starting a server
    result = run(binary, "--db", database, "--panel-port", str(port))
    check(result.returncode == 0, "--panel-port: %s" % result.stderr)
    info = run(binary, "--db", database, "--panel-info").stdout
    check(str(port) in info and "admin" in info, "--panel-info: %s" % info)
    check(os.stat(database).st_mode & 0o077 == 0, "the database is readable by others")
    result = run(binary, "--db", database, "--listen", "127.0.0.1:1")
    check(result.returncode != 0 and "--no-panel" in result.stderr, "a tunnel flag without --no-panel is refused")

    log = open(os.path.join(directory, "server.log"), "w+")
    server = subprocess.Popen([binary, "--db", database], stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
    try:
        check(wait_port(port), "the panel did not start")
        panel = Panel(port)

        # files and login
        for url in ("", "vue/main.js", "res/style.css", "vue/views/TunnelsView.js"):
            status, data, _ = panel.request("GET", url)
            check(status == 200 and len(data) > 100, "GET /%s: %s" % (url, status))
        check(panel.request("GET", "nothing")[0] == 404, "GET /nothing must be 404")
        for url in ("../server.db", "vue/../../server.db"):       # refused by the HTTP server itself
            check(panel.request("GET", url)[0] in (400, 404), "GET /%s is served" % url)
        check(panel.get("api/me")[0] == 401 and panel.get("api/users")[0] == 401, "API without a login")
        check(panel.login("admin", "wrong") == 403, "wrong password")
        check(panel.login() == 200, "admin / admin")
        status, me = panel.get("api/me")
        check(me["username"] == "admin" and me["defaultPassword"] is True and me["version"], "api/me %s" % me)
        check(panel.request("POST", "api/user", {"name": "x", "password": "y"}, header=False)[0] == 403, "POST without the header")

        # tunnels
        status, data = panel.get("api/tunnels")
        check(len(data["tunnels"]) == 1 and data["tunnels"][0]["name"] == "Main", "the first tunnel %s" % data)
        main_tunnel = data["tunnels"][0]
        fields = dict(id=main_tunnel["id"], name="Main", enabled="true", address="127.0.0.1", port=tunnel_port, tls="false",
                      certFile="", keyFile="", response=main_tunnel["responseText"], responseFormat="text")
        check(panel.post("api/tunnel", **fields) == (200, {}), "move the first tunnel")
        check(wait_port(tunnel_port), "the first tunnel does not listen on its new port")

        status, made = panel.post("api/certificate", name="example.org")
        check(status == 200 and os.path.isfile(made["certFile"]) and os.path.isfile(made["keyFile"]), "certificate %s" % made)
        check(os.stat(made["keyFile"]).st_mode & 0o077 == 0, "the private key is readable by others")
        second = dict(id=0, name="Second", enabled="true", address="127.0.0.1", port=second_port, tls="true",
                      certFile=made["certFile"], keyFile=made["keyFile"], response="4f 4b 00 ff 7c", responseFormat="hex")
        check(panel.post("api/tunnel", **second) == (200, {}), "add a TLS tunnel with a binary answer")
        check(wait_port(second_port), "the second tunnel does not listen")
        status, answer = panel.post("api/tunnel", **dict(second, id=0, name="Clash"))
        check(status == 400 and "used by" in answer["error"], "two tunnels on one port: %s" % answer)
        second["id"] = [t for t in panel.get("api/tunnels")[1]["tunnels"] if t["name"] == "Second"][0]["id"]

        # nobody can connect while there is no user
        sock, accepted = tunnel_login(tunnel_port, "alice", "secret")
        check(accepted is False, "without users every login is refused")
        sock.close()

        # users: used at once
        check(panel.post("api/user", oldName="", name="alice", password="secret", enabled="true")[0] == 200, "add alice")
        check(panel.post("api/user", oldName="", name="alice", password="other", enabled="true")[0] == 400, "two users of one name")
        sock, accepted = tunnel_login(tunnel_port, "alice", "secret")
        check(accepted is True, "alice connects")
        tls_sock, accepted = tunnel_login(second_port, "alice", "secret", tls=True, expect=b"OK\x00\xff|")
        check(accepted is True, "alice connects over TLS with the binary answer")

        state = panel.state()
        check(state["overview"]["users"] == 1 and len(state["sessions"]) == 1 and state["sessions"][0]["device"] == "0102030405060708",
              "the live state %s" % state)
        check(state["tunnels"][str(second["id"])]["connections"] == 1, "connections of the second tunnel %s" % state["tunnels"])

        # switching a tunnel off closes its connections only
        check(panel.post("api/tunnel/enable", id=second["id"], enabled="false")[0] == 200, "disable")
        check(closed(tls_sock), "the connection of the disabled tunnel stays open")
        check(not listens(second_port), "the disabled tunnel still listens")
        check(panel.state()["tunnels"][str(main_tunnel["id"])]["connections"] == 1, "the other tunnel lost its connection")
        check(panel.post("api/tunnel/delete", id=second["id"])[0] == 200, "delete the tunnel")
        check(len(panel.get("api/tunnels")[1]["tunnels"]) == 1, "the tunnel is still listed")

        # disconnect and a changed password end the session
        check(panel.post("api/disconnect", id=panel.state()["sessions"][0]["id"])[0] == 200, "disconnect")
        check(closed(sock), "the disconnected tunnel stays open")
        sock, accepted = tunnel_login(tunnel_port, "alice", "secret")
        check(accepted is False, "the disconnected device connects again by itself")
        check(LAST_STATUS[0] == 2, "the disconnected device is not told to stop: %r" % LAST_STATUS[0])
        sock.close()
        sock, accepted = tunnel_login(tunnel_port, "alice", "secret", device=NEW_DEVICE)
        check(accepted is True, "alice connects again")
        check(panel.post("api/user", oldName="alice", name="alice", password="new", enabled="true")[0] == 200, "new password")
        check(closed(sock), "the session of the old password stays open")
        sock, accepted = tunnel_login(tunnel_port, "alice", "secret", device=NEW_DEVICE)
        check(accepted is False, "the old password still works")
        sock.close()
        sock, accepted = tunnel_login(tunnel_port, "alice", "new", device=bytes([3] * 8))
        check(accepted is True, "the new password does not work")
        check(panel.post("api/user", oldName="alice", name="alice", password="", enabled="false")[0] == 200, "disable alice")
        check(closed(sock), "the session of the disabled user stays open")
        sock, accepted = tunnel_login(tunnel_port, "alice", "new", device=bytes([4] * 8))
        check(accepted is False, "a disabled user connects")
        sock.close()

        # account: no password rules, the other logins end
        other = Panel(port)
        check(other.login() == 200, "second login")
        check(panel.post("api/account", current="wrong", username="boss", password="1")[0] == 400, "wrong current password")
        check(panel.post("api/account", current="admin", username="boss", password="1")[0] == 200, "change the account")
        check(other.get("api/me")[0] == 401, "the other login stays valid")
        check(panel.get("api/me")[1] == {"username": "boss", "version": me["version"], "defaultPassword": False}, "api/me after the change")
        info = run(binary, "--db", database, "--panel-info").stdout
        check("boss" in info, "--panel-info shows the new account: %s" % info)

        # settings: port and access path, applied by the restart
        status, settings = panel.get("api/settings")
        keys = {s["key"] for s in settings["settings"]}
        check({"panel-address", "panel-port", "panel-path", "radius-auth-port", "radius-acct-port"} <= keys, "keys %s" % keys)
        check(settings["restartNeeded"] is False, "nothing to restart yet")
        status, answer = panel.post("api/settings", **{"panel-port": tunnel_port})
        check(status == 400, "the panel on the port of a tunnel: %s" % answer)
        check(panel.post("api/settings", **{"panel-path": "secret", "panel-port": moved_port, "panel-address": "127.0.0.1"})[0] == 200, "save")
        check(panel.get("api/settings")[1]["restartNeeded"] is True, "restart needed")
        status, answer = panel.post("api/restart")
        check(answer == {"port": moved_port, "path": "/secret/", "tls": False}, "restart %s" % answer)
        check(wait_port(moved_port), "the panel is not on the new port")
        moved = Panel(moved_port, "/secret/")
        check(moved.request("GET", "/", absolute=True)[0] == 404, "something answers outside the access path")
        check(moved.request("GET", "/api/me", absolute=True)[0] == 404, "the API answers outside the access path")
        check(moved.request("GET", "/secret", absolute=True)[0] == 301, "no redirect to the path")
        check(moved.request("GET", "")[0] == 200 and moved.request("GET", "vue/main.js")[0] == 200, "files below the path")
        check(moved.login("boss", "1") == 200, "login after the restart")

        # the browser is refused after too many wrong passwords
        guesser = Panel(moved_port, "/secret/")
        statuses = [guesser.login("boss", "guess%d" % i) for i in range(8)]
        check(429 in statuses, "no limit of password guesses: %s" % statuses)

        # RADIUS switched on without a server is refused
        status, answer = moved.post("api/settings", **{"radius-enabled": "true"})
        check(status == 400, "RADIUS without a server: %s" % answer)
    finally:
        server.terminate()
        try:
            server.wait(timeout=15)
        except subprocess.TimeoutExpired:
            server.kill()

    result = run(binary, "--db", database, "--panel-reset")
    check(result.returncode == 0, "--panel-reset: %s" % result.stderr)
    info = run(binary, "--db", database, "--panel-info").stdout
    check("6161" in info and "admin" in info and "/secret/" not in info, "after the reset: %s" % info)

    log.seek(0)
    output = log.read()
    check("guess1" not in output and "secret)" not in output, "a password was logged")
    if failures:
        print(output[-3000:])
        print("%d check(s) failed" % len(failures))
    else:
        shutil.rmtree(directory)
        print("panel: all checks passed")
    return 1 if failures else 0


sys.exit(main())
