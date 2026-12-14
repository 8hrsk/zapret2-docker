"""Compare host and Docker IPv4 egress. No VPN or route changes."""
from concurrent.futures import ThreadPoolExecutor
import http.client
import ipaddress
import json
import os
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import sys
import uuid

IMAGE = "python@sha256:bc21b0346f531d55bcf3759f1f03df668fa0f0ba6bb1f5fa50f395f9dd680ea7"
TIMEOUT = 6


def https(name, address, path):
    with socket.create_connection((address, 443), TIMEOUT) as raw:
        with ssl.create_default_context().wrap_socket(raw, server_hostname=name) as sock:
            sock.sendall(f"GET {path} HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n".encode())
            resp = http.client.HTTPResponse(sock)
            resp.begin()
            if resp.status != 200:
                raise ValueError(f"HTTP {resp.status}")
            data = resp.read(4096).decode().strip()
            if name == "1.1.1.1":
                data = dict(line.split("=", 1) for line in data.splitlines() if "=" in line)["ip"]
            return str(ipaddress.IPv4Address(data))


def stun(address):
    # RFC 8489 Binding Request, no credentials or device identifiers.
    tid = os.urandom(12)
    magic = 0x2112A442
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(TIMEOUT)
        sock.connect((address, 19302))
        sock.send(struct.pack("!HHI12s", 1, 0, magic, tid))
        data = sock.recv(2048)
    kind, length, cookie, reply_id = struct.unpack_from("!HHI12s", data)
    if (kind, cookie, reply_id, length) != (0x101, magic, tid, len(data) - 20):
        raise ValueError("Invalid STUN response")
    pos = 20
    while pos + 4 <= len(data):
        tag, size = struct.unpack_from("!HH", data, pos)
        pos += 4
        if tag in (1, 0x20) and size == 8 and data[pos + 1] == 1:
            val = struct.unpack_from("!I", data, pos + 4)[0]
            return str(ipaddress.IPv4Address(val ^ (magic if tag == 0x20 else 0)))
        pos += (size + 3) & ~3
    raise ValueError("Missing STUN address")


def probe(destinations, inside=False):
    results = {}
    if inside:
        for family in ("-4", "-6"):
            results[family] = subprocess.check_output(["ip", family, "route"], text=True).strip()
        results["dns"] = [s.split()[1] for s in Path("/etc/resolv.conf").read_text().splitlines()
                          if s.startswith("nameserver ")]
    for key, name, addr, path in destinations:
        try:
            if not addr:
                raise ValueError("host DNS failed")
            results[key] = stun(addr) if key == "UDP" else https(name, addr, path)
        except (OSError, ValueError, KeyError, http.client.HTTPException, struct.error) as e:
            results[key] = "error: " + str(e)
    return results


def docker(*args, **kwargs):
    return subprocess.run(["docker", *args], check=True, stdout=subprocess.PIPE,
                          timeout=100, **kwargs).stdout.decode().strip()


def container(network, destinations):
    source = Path(__file__).read_bytes()
    out = docker("run", "--rm", "-i", "--network", network, "--cap-drop=ALL",
                 "--security-opt=no-new-privileges", "--read-only", "--user", "65534:65534",
                 IMAGE, "python", "-I", "-", "--inside", json.dumps(destinations), input=source)
    return json.loads(out)


def compare():
    destinations = []
    for key, name, path in [("Cloudflare", "1.1.1.1", "/cdn-cgi/trace"),
                            ("ipify", "api.ipify.org", "/"), ("UDP", "stun.l.google.com", "")]:
        try:
            ip = socket.gethostbyname(name)
        except socket.gaierror:
            ip = None
        destinations.append((key, name, ip, path))
    custom = docker("network", "create", "--driver", "bridge", "z2-probe-" + uuid.uuid4().hex[:12])
    try:
        with ThreadPoolExecutor(3) as pool:
            host = pool.submit(probe, destinations)
            bridge = pool.submit(container, "bridge", destinations)
            other = pool.submit(container, custom, destinations)
            results = {"host": host.result(), "bridge": bridge.result(), "custom": other.result()}
    finally:
        docker("network", "rm", custom)
    aliases = {}
    ok = True
    for key, _, _, _ in destinations:
        values = [r[key] for r in results.values()]
        if any(v.startswith("error:") for v in values):
            verdict = "incomplete"
            ok = False
        else:
            verdict = "same" if len(set(values)) == 1 else "different"
        print(key, verdict)
        for row in results.values():
            ip = row[key]
            if "--show-ip" not in sys.argv and not ip.startswith("error:"):
                row[key] = aliases.setdefault(ip, "IP-" + str(len(aliases) + 1))
    print(json.dumps(results, indent=2))
    return 0 if ok else 1


if __name__ == "__main__":
    if sys.argv[1:2] == ["--inside"]:
        print(json.dumps(probe(json.loads(sys.argv[2]), True)))
    else:
        sys.exit(compare())
