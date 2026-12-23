#!/usr/bin/env python3
"""Tests ArsPandServer as a black box: a handshake of any shape (binary, without line ends, with blank lines inside, in pieces),
the login packet (bytes 0..254 of a different size and content every time), then a yamux ping and a SOCKS5 CONNECT through a mux
stream to a local echo server.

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

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import authpacket as lp

DEVICE = bytes([9, 9, 9, 9, 9, 9, 9, 9])
_request = lp.request


def request_with_device(user, password, device_id=DEVICE):
    return _request(user, password, device_id)


lp.request = request_with_device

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


def read_answer(sock, timeout=5.0):
    """reads one auth-packet answer: True accepted, False refused, None nothing (or not an answer) within the timeout"""
    sock.settimeout(timeout)
    data = b""
    while True:
        verdict = lp.decode_response(data) if data else None
        if verdict is not None:
            return verdict
        try:
            chunk = sock.recv(4096)
        except (socket.timeout, OSError):
            return None
        if not chunk:
            return False if data else None
        data += chunk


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
    def __init__(self, binary, *args, commands=False):
        self.port = free_port()
        self.process = subprocess.Popen([binary, "--no-panel", "--listen", "127.0.0.1:%d" % self.port, "--allow-private", "--threads", "2", *args],
                                        stdin=subprocess.PIPE if commands else subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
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
    "no line end at all": b"SSH /x7Kd/ HTTP/1.1 Host: mojz.ir Upgrade: websocket",
    "blank lines in the middle": b"GET / HTTP/1.1\r\n\r\nHost: a\r\n\r\n\r\nX: y\r\n\r\n",
    "binary": bytes([0x16, 0x03, 0x01, 0x00, 0xA5, 0x01, 0x00, 0x00, 0xA1, 0x03, 0x03]) + bytes(range(0, 60)),
    "binary with a NUL and no newline": b"\x00\x01\x02\xfe\xff-not-a-header-",
    "one short line": b"hello world",
    "capital letters only": b"HELLOWORLDSSH",
    "very short, with a 0xFF byte": b"\x01\xff",
    "all byte values but 255": bytes(range(0, 255)),
}


def read_101(sock):
    answer = read_until(sock, b"\r\n\r\n")
    check(answer.startswith(b"HTTP/1.1 101 "), "answer %r" % answer[:80])
    return answer


def check_handshakes(binary):
    accounts = []
    for account in ("anyone:anything", "bytewise:pw", "nohandshake:pw", "nohandshake2:pw", "u:p", "same:same"):
        accounts += ["--user", account]
    server = Server(binary, *accounts)
    for name, request in HANDSHAKES.items():
        sock = server.connect()
        sock.sendall(request)
        answer = read_101(sock)
        keys = [l for l in request.replace(b"\r", b"").split(b"\n") if l.lower().startswith(b"sec-websocket-key")]
        if keys:
            key = keys[0].split(b":")[1].strip()
            expected = base64.b64encode(hashlib.sha1(key + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest())
            check(b"Sec-WebSocket-Accept: " + expected + b"\r\n" in answer, "%s: accept value %r" % (name, answer))
        else:
            check(b"Sec-WebSocket-Accept" not in answer, "%s: accept without a key: %r" % (name, answer))
        sock.sendall(lp.request("anyone", "anything"))
        check(read_answer(sock) is True, "%s: login not accepted" % name)
        sock.close()

    # the handshake arrives in small pieces, the login in single bytes
    sock = server.connect()
    request = HANDSHAKES["ssh-like, random path, CRLF"]
    for i in range(0, len(request), 7):
        sock.sendall(request[i:i + 7])
        time.sleep(0.01)
    read_101(sock)
    login = lp.request("bytewise", "pw")
    for i in range(len(login)):
        sock.sendall(login[i:i + 1])
        time.sleep(0.005)
    check(read_answer(sock) is True, "login in single bytes")
    sock.close()

    # an empty header: no handshake, the login is the first thing, and no 101 comes back
    sock = server.connect()
    sock.sendall(lp.request("nohandshake", "pw"))
    check(read_answer(sock) is True, "no handshake: login accepted at once")
    sock.close()
    sock = server.connect()
    login = lp.request("nohandshake2", "pw")
    for i in range(0, len(login), 5):
        sock.sendall(login[i:i + 5])
        time.sleep(0.01)
    check(read_answer(sock) is True, "no handshake, login in pieces")
    sock.close()

    # the handshake and the login in ONE segment, then mux bytes right behind the login
    sock = server.connect()
    sock.sendall(HANDSHAKES["blank lines in the middle"] + lp.request("u", "p") + frame(2, 1, 0, 0x2A))
    data = read_until(sock, b"\r\n\r\n")
    check(data.startswith(b"HTTP/1.1 101 "), "pipelined: 101")
    rest = data.split(b"\r\n\r\n", 1)[1]
    sock.settimeout(5)
    while True:
        r = lp.parse_at(rest, 0)
        if r[0] == "complete" and len(rest) >= r[1] + 12:
            break
        if r[0] == "invalid":
            break
        rest += sock.recv(4096)
    check(r[0] == "complete" and r[2] == b"\x00", "pipelined: login answer")
    check(rest[r[1]:r[1] + 12] == frame(2, 2, 0, 0x2A), "pipelined: ping answered after the login: %r" % rest[r[1]:r[1] + 12])
    sock.close()

    # the answers (and with them the data of the packets) differ in size and in content every time
    answers = []
    for i in range(40):
        sock = server.connect()
        sock.sendall(HANDSHAKES["plain GET"])
        read_101(sock)
        sock.sendall(lp.request("same", "same"))
        sock.settimeout(5)
        data = b""
        while lp.parse_at(data, 0)[0] == "incomplete":
            data += sock.recv(4096)
        answers.append(data)
        sock.close()
    check(len({len(a) for a in answers}) > 5, "answer sizes vary: %s" % sorted({len(a) for a in answers}))
    check(len(set(answers)) == len(answers), "no two answers are equal")
    check(all(255 not in a for a in answers), "no answer contains the byte 255")
    check(len(set(b for a in answers for b in a)) > 150, "answer bytes spread over the range, not a few letters")
    output = server.stop()
    check("login of" not in output, "unexpected refusals: %s" % output)


def check_refusals(binary):
    server = Server(binary, "--user", "alice:secret", "--user", "bob:p:with:colons", "--handshake-timeout", "2")

    def login(user, password, handshake=True):
        sock = server.connect()
        if handshake:
            sock.sendall(HANDSHAKES["plain GET"])
            read_101(sock)
        sock.sendall(lp.request(user, password))
        return sock, read_answer(sock)

    sock, answer = login("alice", "secret")
    check(answer is True, "alice accepted: %r" % answer)
    sock.close()
    sock, answer = login("bob", "p:with:colons")
    check(answer is True, "bob (colons in the password) accepted: %r" % answer)
    sock.close()
    for name, user, password, handshake in (("wrong password", "alice", "wrong", False), ("wrong user", "alic", "secret", True),
                                             ("empty password", "alice", "", True), ("password with a suffix", "alice", "secret2", True)):
        sock, answer = login(user, password, handshake)
        check(answer is False and closed_by_peer(sock), "%s: %r and closed" % (name, answer))
        sock.close()

    # packets that are packets but not logins: an empty user name, lengths that do not add up
    for name, content in (("empty user name", b"\x00\x00"), ("lengths do not add up", b"\x05ab\x01x"), ("a single byte", b"\x01")):
        sock = server.connect()
        sock.sendall(HANDSHAKES["plain GET"])
        read_101(sock)
        sock.sendall(lp.encode_random(content, 0, 40))
        check(read_answer(sock) is False and closed_by_peer(sock), "%s: refused and closed" % name)
        sock.close()

    # an auth packet with one byte changed is not a packet at all (nothing to find): dropped after --handshake-timeout
    sock = server.connect()
    sock.sendall(HANDSHAKES["plain GET"])
    read_101(sock)
    broken = bytearray(lp.request("alice", "secret"))
    broken[10] = (broken[10] + 1) % 255
    sock.sendall(bytes(broken))
    start = time.time()
    check(closed_by_peer(sock, 8) and time.time() - start < 6, "a damaged login packet is never accepted")
    sock.close()

    # more than 16 KiB and still no login: refused and closed at once
    sock = server.connect()
    sock.sendall(HANDSHAKES["plain GET"])
    read_101(sock)
    sock.sendall(b"\x00" * 20000)
    check(read_answer(sock) is False and closed_by_peer(sock), "no login within 16 KiB: refused")
    sock.close()

    # binary garbage is a handshake like any other (a 101) and then nothing follows: dropped after --handshake-timeout (2 s)
    sock = server.connect()
    sock.sendall(b"\x16\x03\x01\x00\xa5" + b"\x00" * 40)
    read_101(sock)
    start = time.time()
    check(closed_by_peer(sock, 8) and time.time() - start < 6, "no login after the handshake: dropped")
    sock.close()

    # mux frames without a login: nothing is processed, the connection times out
    sock = server.connect()
    sock.sendall(HANDSHAKES["plain GET"])
    read_101(sock)
    sock.sendall(frame(2, 1, 0, 1))
    start = time.time()
    check(closed_by_peer(sock, 8) and time.time() - start < 6, "mux frame without a login is never answered")
    sock.close()

    # a login that never ends
    sock = server.connect()
    sock.sendall(HANDSHAKES["plain GET"])
    read_101(sock)
    sock.sendall(lp.request("alice", "secret")[:20])
    start = time.time()
    check(closed_by_peer(sock, 8) and time.time() - start < 6, "unfinished login is dropped")
    sock.close()
    output = server.stop()
    check("login of 'alice' (device 0909090909090909) refused" in output, "the refusal is logged: %s" % output[-400:])
    check("secret" not in output, "a password was logged: %s" % [l for l in output.splitlines() if "secret" in l])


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
    read_101(sock)
    sock.sendall(lp.request("alice", "secret"))
    check(read_answer(sock) is True, "mux: login")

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


def start_tunnel(server, user, password, device_id):
    sock = server.connect()
    sock.sendall(HANDSHAKES["ssh-like, random path, CRLF"])
    read_101(sock)
    sock.sendall(lp.request(user, password, device_id))
    answer = read_answer(sock)
    return sock, answer


def check_device_sessions(binary):
    """Device-ID: tunnels of one device make one session, other devices separate ones; a login without it is refused."""
    server = Server(binary, "--user", "alice:secret", "--session-linger", "2", commands=True)
    device_a = bytes([1, 2, 3, 4, 5, 6, 7, 8])
    device_b = bytes([8, 7, 6, 5, 4, 3, 2, 1])

    tunnels_a = []
    for _ in range(4):
        sock, answer = start_tunnel(server, "alice", "secret", device_a)
        check(answer is True, "device a: tunnel accepted")
        tunnels_a.append(sock)
    sock_b, answer = start_tunnel(server, "alice", "secret", device_b)
    check(answer is True, "device b: accepted")
    sock, answer = start_tunnel(server, "alice", "secret", b"")
    check(answer is False, "a login without a Device-ID is refused")
    sock.close()
    sock, answer = start_tunnel(server, "alice", "zq9-not-the-password", device_a)
    check(answer is False, "device a with a wrong password: refused although the device has a session")
    sock.close()

    server.process.stdin.write("sessions\n")
    server.process.stdin.flush()
    time.sleep(1.2)

    # close every tunnel of device a: the session lingers, a reconnect continues it
    for t in tunnels_a:
        t.close()
    time.sleep(0.5)
    reconnect, answer = start_tunnel(server, "alice", "secret", device_a)
    check(answer is True, "device a: reconnect accepted")
    reconnect.close()
    sock_b.close()
    time.sleep(3.5)         # longer than the linger time: the sessions end

    server.process.stdin.write("sessions\n")
    server.process.stdin.flush()
    time.sleep(0.5)
    output = server.stop()

    started = [line for line in output.splitlines() if "] session " in line and " started:" in line]
    check(len(started) == 2, "two sessions started (device a, device b), got %d: %s" % (len(started), started))
    check(any("device 0102030405060708" in line for line in started), "device a is named by its Device-ID in the log")
    check("without Device-ID" in output, "the refusal of the login without a Device-ID is logged")
    online = [line for line in output.splitlines() if line.startswith("online sessions:")]
    check(len(online) == 2 and online[0] == "online sessions: 2", "two online sessions listed: %s" % online)
    check(online[1] == "online sessions: 0", "all sessions ended after the linger time: %s" % online)
    first_list = output.split("online sessions: 2", 1)[1].split("online sessions:", 1)[0]
    check("tunnels=4" in first_list, "the four tunnels of device a are one session: %s" % first_list)
    ended = [line for line in output.splitlines() if "] session " in line and " ended" in line]
    check(len(ended) == 2, "two sessions ended, got %d" % len(ended))
    check("secret" not in output and "zq9-not-the-password" not in output, "a password was logged")


def check_custom_answer(binary):
    """The answer to the handshake is whatever was configured: no HTTP, binary bytes; and without any account nobody gets in."""
    server = Server(binary, "--response", "HI \\x00\\xff[crlf][random=4,4]|")
    sock = server.connect()
    sock.sendall(b"anything at all")
    answer = read_until(sock, b"|")
    check(answer.startswith(b"HI \x00\xff\r\n") and len(answer) == 12, "custom answer %r" % answer)
    sock.sendall(lp.request("alice", "secret"))
    check(read_answer(sock) is False and closed_by_peer(sock), "no account configured: every login is refused")
    sock.close()
    server.stop()


def main():
    binary = sys.argv[1]
    check_handshakes(binary)
    check_custom_answer(binary)
    check_refusals(binary)
    check_socks_through_mux(binary)
    check_device_sessions(binary)
    if failures:
        print("%d check(s) failed" % len(failures))
        return 1
    print("ArsPandServer: all checks passed")
    return 0


sys.exit(main())
