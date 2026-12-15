#!/usr/bin/env python3
"""Tests ArsPandServer as a black box: handshake of any shape, the user name / password step, then a yamux ping and a
SOCKS5 CONNECT through a mux stream to a local echo server.

usage: serverTest.py <path of ArsPandServer>
"""
import base64
import hashlib
import os
import socket
import struct
import subprocess
import sys
import threading
import time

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


def auth_request(user, password):
    user, password = user.encode(), password.encode()
    return bytes([1, len(user)]) + user + bytes([len(password)]) + password


def read_exact(sock, count, timeout=5.0):
    sock.settimeout(timeout)
    data = b""
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            break
        data += chunk
    return data


def read_until(sock, marker, timeout=5.0):
    sock.settimeout(timeout)
    data = b""
    while marker not in data:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
    return data


def closed_by_peer(sock, timeout=5.0):
    sock.settimeout(timeout)
    try:
        while True:
            if not sock.recv(4096):
                return True
    except socket.timeout:
        return False
    except OSError:
        return True


def frame(kind, flags, stream, length, payload=b""):
    return struct.pack(">BBHII", 0, kind, flags, stream, length) + payload


class Server:
    def __init__(self, binary, *args):
        self.port = free_port()
        self.process = subprocess.Popen([binary, "--listen", "127.0.0.1:%d" % self.port, "--allow-private", "--threads", "2", *args],
                                        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        deadline = time.time() + 10
        while time.time() < deadline:
            try:
                socket.create_connection(("127.0.0.1", self.port), timeout=0.2).close()
                return
            except OSError:
                time.sleep(0.1)
        raise RuntimeError("the server did not start")

    def stop(self):
        self.process.terminate()
        try:
            return self.process.communicate(timeout=10)[0]
        except subprocess.TimeoutExpired:
            self.process.kill()
            return self.process.communicate()[0]

    def connect(self):
        return socket.create_connection(("127.0.0.1", self.port), timeout=5)


HANDSHAKES = {
    "ssh-like, random path, CRLF": b"SSH /aB3xQ9ZkLm/ HTTP/1.1\r\nHost: mojz.ir\r\nUpgrade: websocket\r\n\r\n",
    "LF only (the second header of the VPN API)": b"SSH / HTTP/1.1\nHost: mojz.ir\nUpgrade: websocket\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jelQ==\n\n",
    "plain GET": b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
    "websocket upgrade with a key": b"GET /chat HTTP/1.1\r\nHost: s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                                    b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
    "one line only": b"HELLO\r\n\r\n",
    "mixed line ends": b"X / Y\r\nA: b\n\r\n",
}


def check_handshakes(binary):
    server = Server(binary)
    for name, request in HANDSHAKES.items():
        sock = server.connect()
        sock.sendall(request)
        answer = read_until(sock, b"\r\n\r\n")
        check(answer.startswith(b"HTTP/1.1 101 "), "%s: answer %r" % (name, answer))
        if b"Sec-WebSocket-Key" in request:
            key = [l for l in request.replace(b"\r", b"").split(b"\n") if l.lower().startswith(b"sec-websocket-key")][0].split(b":")[1].strip()
            expected = base64.b64encode(hashlib.sha1(key + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest())
            check(b"Sec-WebSocket-Accept: " + expected + b"\r\n" in answer, "%s: accept value %r" % (name, answer))
        else:
            check(b"Sec-WebSocket-Accept" not in answer, "%s: accept without a key: %r" % (name, answer))
        sock.sendall(auth_request("anyone", "anything"))
        check(read_exact(sock, 2) == b"\x01\x00", "%s: login not accepted" % name)
        sock.close()

    # the request arrives in small pieces
    sock = server.connect()
    request = HANDSHAKES["ssh-like, random path, CRLF"]
    for i in range(0, len(request), 7):
        sock.sendall(request[i:i + 7])
        time.sleep(0.01)
    check(read_until(sock, b"\r\n\r\n").startswith(b"HTTP/1.1 101 "), "handshake in pieces")
    login = auth_request("bytewise", "pw")
    for i in range(len(login)):
        sock.sendall(login[i:i + 1])
        time.sleep(0.01)
    check(read_exact(sock, 2) == b"\x01\x00", "login in single bytes")
    sock.close()

    # an empty header: no handshake, the login is the first thing
    sock = server.connect()
    sock.sendall(auth_request("nohandshake", "pw"))
    check(read_exact(sock, 2) == b"\x01\x00", "no handshake: login accepted at once")
    sock.close()

    # the request and the login in ONE segment, then mux bytes right behind the login
    sock = server.connect()
    sock.sendall(HANDSHAKES["plain GET"] + auth_request("u", "p") + frame(2, 1, 0, 0x2A))
    data = read_until(sock, b"\r\n\r\n")
    rest = data.split(b"\r\n\r\n", 1)[1]
    while len(rest) < 2 + 12:
        rest += sock.recv(4096)
    check(rest[:2] == b"\x01\x00", "pipelined: login answer")
    check(rest[2:14] == frame(2, 2, 0, 0x2A), "pipelined: ping answered after the login: %r" % rest[2:14])
    sock.close()
    output = server.stop()
    check("login of" not in output, "unexpected refusals: %s" % output)


def check_refusals(binary):
    server = Server(binary, "--user", "alice:secret", "--user", "bob:p:with:colons", "--handshake-timeout", "2")

    def login(user, password, handshake=True):
        sock = server.connect()
        if handshake:
            sock.sendall(HANDSHAKES["plain GET"])
            read_until(sock, b"\r\n\r\n")
        sock.sendall(auth_request(user, password))
        answer = read_exact(sock, 2)
        return sock, answer

    sock, answer = login("alice", "secret")
    check(answer == b"\x01\x00", "alice accepted: %r" % answer)
    sock.close()
    sock, answer = login("bob", "p:with:colons")
    check(answer == b"\x01\x00", "bob (colons in the password) accepted: %r" % answer)
    sock.close()
    sock, answer = login("alice", "wrong", handshake=False)
    check(answer == b"\x01\x01" and closed_by_peer(sock), "wrong password: %r and closed" % answer)
    sock.close()
    sock, answer = login("alic", "secret")
    check(answer == b"\x01\x01" and closed_by_peer(sock), "wrong user: %r and closed" % answer)
    sock.close()
    sock, answer = login("alice", "")
    check(answer == b"\x01\x01" and closed_by_peer(sock), "empty password: %r" % answer)
    sock.close()
    sock, answer = login("alice", "secret2")
    check(answer == b"\x01\x01", "password with a suffix: %r" % answer)
    sock.close()

    # mux frames without a login, and a user name of length 0
    for name, junk in (("mux frame first", frame(2, 1, 0, 1)), ("empty user name", b"\x01\x00\x00")):
        sock = server.connect()
        sock.sendall(HANDSHAKES["plain GET"])
        read_until(sock, b"\r\n\r\n")
        sock.sendall(junk)
        answer = read_exact(sock, 2)
        check(answer == b"\x01\x01" and closed_by_peer(sock), "%s: %r" % (name, answer))
        sock.close()

    # binary garbage instead of a handshake
    sock = server.connect()
    sock.sendall(b"\x16\x03\x01\x00\xa5" + b"\x00" * 40)
    check(read_until(sock, b"\r\n\r\n").startswith(b"HTTP/1.1 404") and closed_by_peer(sock), "binary garbage is refused")
    sock.close()

    # a handshake that never ends, a login that never ends: dropped after --handshake-timeout (2 s)
    sock = server.connect()
    sock.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n")
    start = time.time()
    check(closed_by_peer(sock, 8) and time.time() - start < 6, "unfinished handshake is dropped")
    sock.close()
    sock = server.connect()
    sock.sendall(HANDSHAKES["plain GET"])
    read_until(sock, b"\r\n\r\n")
    sock.sendall(b"\x01\x05al")
    start = time.time()
    check(closed_by_peer(sock, 8) and time.time() - start < 6, "unfinished login is dropped")
    sock.close()
    output = server.stop()
    check("login of 'alice' refused" in output, "the refusal is logged: %s" % output[-400:])
    check("secret" not in output, "a password was logged")


def check_socks_through_mux(binary):
    echo = socket.socket()
    echo.bind(("127.0.0.1", 0))
    echo.listen(4)
    echo_port = echo.getsockname()[1]

    def serve():
        while True:
            try:
                connection, _ = echo.accept()
            except OSError:
                return
            def pump(c=connection):
                while True:
                    data = c.recv(4096)
                    if not data:
                        c.close()
                        return
                    c.sendall(data.upper())
            threading.Thread(target=pump, daemon=True).start()
    threading.Thread(target=serve, daemon=True).start()

    server = Server(binary, "--user", "alice:secret")
    sock = server.connect()
    sock.sendall(HANDSHAKES["ssh-like, random path, CRLF"])
    read_until(sock, b"\r\n\r\n")
    sock.sendall(auth_request("alice", "secret"))
    check(read_exact(sock, 2) == b"\x01\x00", "mux: login")

    sock.sendall(frame(2, 1, 0, 7))                                     # ping
    check(read_exact(sock, 12) == frame(2, 2, 0, 7), "mux: ping answered")

    request = bytes([5, 1, 0, 1, 127, 0, 0, 1]) + struct.pack(">H", echo_port)       # SOCKS5 CONNECT 127.0.0.1:echo
    sock.sendall(frame(1, 1, 1, 0))                                                   # open stream 1 (window update + SYN)
    sock.sendall(frame(0, 0, 1, len(request), request))
    seen = b""
    deadline = time.time() + 5
    sock.settimeout(1)
    while time.time() < deadline and b"HELLO" not in seen:
        try:
            if seen.count(b"\x05\x00") and b"HELLO" not in seen and not getattr(check_socks_through_mux, "sent", False):
                sock.sendall(frame(0, 0, 1, 5, b"hello"))
                check_socks_through_mux.sent = True
            chunk = sock.recv(4096)
        except socket.timeout:
            continue
        if not chunk:
            break
        seen += chunk
    check(b"HELLO" in seen, "mux: SOCKS5 connect + echo through the tunnel: %r" % seen[:200])
    sock.close()
    echo.close()
    output = server.stop()
    check("tunnel established" in output, "tunnel established is logged after the login")


def main():
    binary = sys.argv[1]
    check_handshakes(binary)
    check_refusals(binary)
    check_socks_through_mux(binary)
    if failures:
        print("%d check(s) failed" % len(failures))
        return 1
    print("ArsPandServer: all checks passed")
    return 0


sys.exit(main())
