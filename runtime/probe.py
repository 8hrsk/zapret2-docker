"""DNS and transport checks, running inside the isolated diagnostic peer."""
import ipaddress
import json
import os
from pathlib import Path
import socket
import signal
import struct
import subprocess
import sys
import time
import tempfile
from policy import domain

SERVER = "10.77.0.1"


def run(*args, **kw):
    return subprocess.run(args, check=True, **kw)


def exact(sock, length):
    data = b""
    while len(data) < length:
        part = sock.recv(length-len(data))
        if not part:
            raise OSError("DNS connection closed")
        data += part
    return data


def resolve(name, tcp=False, port=53):
    domain(name)
    tid = os.urandom(2)
    question = b"".join(bytes([len(part)]) + part.encode() for part in name.split(".")) + b"\0\0\1\0\1"
    request = tid + struct.pack("!5H", 256, 1, 0, 0, 0) + question
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as sock:
        sock.settimeout(7)
        sock.connect((SERVER, port))
        if tcp:
            sock.sendall(struct.pack("!H", len(request)) + request)
            response = exact(sock, int.from_bytes(exact(sock, 2), "big"))
        else:
            sock.send(request)
            response = sock.recv(4096)
    if response[:2] != tid or len(response) < len(request) or not response[2] & 128 or response[3] & 15:
        raise ValueError("Invalid DNS response")
    if response[2] & 2 and not tcp:
        return resolve(name, True, port)
    if response[12:len(request)].lower() != question:
        raise ValueError("Mismatched question")
    pos = len(request)
    for _ in range(int.from_bytes(response[6:8], "big")):
        while 0 < response[pos] < 64:
            pos += 1 + response[pos]
        pos += 2 if response[pos] & 192 == 192 else 1
        rr, cls, _, size = struct.unpack_from("!HHIH", response, pos)
        pos += 10
        if rr == cls == 1 and size == 4:
            ip = ipaddress.IPv4Address(response[pos:pos+4])
            if not ip.is_global or ip.is_multicast:
                raise ValueError("Non-public DNS answer")
            return str(ip)
        pos += size
    raise ValueError("No IPv4 answer")


def fetch(name, ip, proto):
    domain(name)
    if not ipaddress.IPv4Address(ip).is_global:
        raise ValueError("Public IP required")
    port, scheme = (80, "http") if proto == "http" else (443, "https")
    args = ["curl", "-q", "--silent", "--noproxy", "*", "--ipv4", "--max-time", "8",
            "--connect-timeout", "5", "--max-filesize", "4194304", "--output", "/dev/null",
            "--write-out", "%{response_code} %{time_total} %{http_version}",
            "--resolve", f"{name}:{port}:{ip}"]
    if proto == "h3":
        args += ["--http3-only"]
    elif proto == "tls12":
        args += ["--tlsv1.2", "--tls-max", "1.2"]
    elif proto == "tls13":
        args += ["--tlsv1.3", "--tls-max", "1.3"]
    elif proto == "tls":
        args += ["--tlsv1.2"]
    with tempfile.TemporaryDirectory() as d:
        body = Path(d)/"body"
        args[args.index("/dev/null")] = str(body)
        result = subprocess.run(args + [f"{scheme}://{name}/"], capture_output=True, text=True, timeout=12)
        if not result.returncode:
            data = body.read_bytes() if body.exists() else b""
            if not data or (name == "example.org" and b"Example Domain" not in data):
                return {"error": "body"}
    values = result.stdout.split()
    if result.returncode or len(values) != 3:
        return {"error": "curl-" + str(result.returncode)}
    code, seconds, ver = values
    if not (200 <= int(code) < 300) or (proto == "h3" and ver != "3"):
        return {"error": "http-" + code}
    return {"ms": max(1, round(float(seconds)*1000)), "http": ver, "code": int(code)}


def start():
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    gateway = socket.gethostbyname("gateway")
    run("ip", "link", "add", "wgtest", "type", "wireguard")
    run("wg", "set", "wgtest", "private-key", "/client/key", "peer",
        Path("/client/server.pub").read_text().strip(), "allowed-ips", "0.0.0.0/0",
        "endpoint", gateway + ":51820")
    run("ip", "addr", "add", "10.77.0.254/32", "dev", "wgtest")
    run("ip", "link", "set", "wgtest", "mtu", "1360", "up")
    run("ip", "route", "replace", "default", "dev", "wgtest")
    Path("/run/ready").touch()
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    cmd, *args = sys.argv[1:]
    if cmd == "start":
        start()
    elif cmd == "resolve":
        print(resolve(args[0], len(args) > 1))
    elif cmd == "fetch":
        print(json.dumps(fetch(*args)))
    elif cmd == "test":
        for tcp in [False, True]:
            ip = resolve("example.org", tcp)
            print(("TCP" if tcp else "UDP") + " DNS through wgtest: OK")
        result = fetch("example.org", ip, "tls")
        print(result)
        sys.exit(0 if "ms" in result else 1)
