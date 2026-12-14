"""Run inside the disposable lab container only. No queue or route changes."""
from pathlib import Path
import ipaddress
import http.client
import os
import socket
import ssl
import struct
import subprocess
import tarfile
import time

import z2
from z2 import require


def read_exact(sock, size):
    packets = bytearray()
    while len(packets) < size:
        chunk = sock.recv(size - len(packets))
        require(chunk, "DNS TCP connection closed")
        packets.extend(chunk)
    return bytes(packets)


def dns_query(tcp):
    tid = os.urandom(2)
    query = tid + struct.pack("!5H", 0x100, 1, 0, 0, 0) + b"\x07example\x03org\x00\x00\x01\x00\x01"
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as sock:
        sock.settimeout(7)
        sock.connect(("127.0.0.1", 5353))
        if tcp:
            sock.sendall(struct.pack("!H", len(query)) + query)
            data = read_exact(sock, struct.unpack("!H", read_exact(sock, 2))[0])
        else:
            sock.send(query)
            data = sock.recv(4096)
    require(len(data) >= len(query) and data[:2] == tid and data[2] & 128 and not data[3] & 15
            and data[12:len(query)].lower() == query[12:], "Invalid DNS reply")
    pos = len(query)
    for _ in range(int.from_bytes(data[6:8], "big")):
        while data[pos] and data[pos] < 64:
            pos += 1 + data[pos]
        pos += 2 if data[pos] & 192 == 192 else 1
        rr, cls, _, size = struct.unpack_from("!HHIH", data, pos)
        pos += 10
        if rr == cls == 1 and size == 4:
            address = ipaddress.IPv4Address(data[pos:pos+4])
            require(address.is_global, "DNS response is not a public IPv4 address")
            return str(address)
        pos += size
    raise ValueError("Missing A record for example.org")


def check_https(address):
    # Keep certificate and SNI checks while using exactly the address from DoH.
    with socket.create_connection((address, 443), timeout=8) as sock:
        with ssl.create_default_context().wrap_socket(sock, server_hostname="example.org") as tls:
            tls.sendall(b"GET / HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\n\r\n")
            response = http.client.HTTPResponse(tls)
            response.begin()
            require(response.status == 200 and b"Example Domain" in response.read(16384),
                    "HTTPS response did not match example.org")


def count_outbound(sniffer):
    plain = tls = 0
    sniffer.settimeout(0.25)
    while True:
        try:
            frame, addr = sniffer.recvfrom(128)
        except socket.timeout:
            return plain, tls
        if addr[2] != socket.PACKET_OUTGOING or frame[12:14] != b"\x08\x00":
            continue
        ip = frame[14:]
        if ip[9] not in (6, 17):
            continue
        offset = (ip[0] & 15) * 4
        port = int.from_bytes(ip[offset + 2:offset + 4], "big")
        plain += int(port == 53)
        tls += int(port == 443 and ip[9] == 6 and ip[16:20] == socket.inet_aton("1.0.0.1"))


def main():
    archive = Path("/bundles/dns.tar.gz")
    z2.check_archive(archive, z2.LOCK["dnscrypt_proxy"])
    with tarfile.open(archive, "r:gz") as t:
        exe = Path("/tmp/dnscrypt-proxy")
        exe.write_bytes(t.extractfile("linux-x86_64/dnscrypt-proxy").read())
        exe.chmod(0o755)
    config = Path("/tmp/dnscrypt.toml")
    config.write_bytes(Path("/app/dnscrypt.toml").read_bytes())
    config.chmod(0o600)
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as monitor:
        monitor.bind(("eth0", 0))
        daemon = subprocess.Popen([str(exe), "-config", str(config)])
        try:
            deadline = time.monotonic() + 25
            while time.monotonic() < deadline:
                require(daemon.poll() is None, "dnscrypt-proxy exited")
                try:
                    dns_query(True)
                    break
                except (OSError, ValueError):
                    time.sleep(0.5)
            else:
                raise TimeoutError("DoH resolver startup")
            print("OK DNS over local TCP -> DoH")
            z2.install(Path("/bundles/zapret2.tar.gz"))
            address = dns_query(False)
            print("OK DNS over local UDP -> DoH")
            check_https(address)
            print("OK HTTPS example.org via address returned by the DoH resolver")
            plain, tls = count_outbound(monitor)
            print(f"eth0 outgoing IPv4 packets: TCP/UDP 53 = {plain}, DoH target TCP 443 = {tls}")
            require(not plain and tls > 0 and daemon.poll() is None, "Encrypted DNS check failed")
            print("OK encrypted DNS + nfqws2 startup checks. No traffic interception.")
        finally:
            daemon.terminate()
            daemon.wait(timeout=8)


if __name__ == "__main__":
    main()
