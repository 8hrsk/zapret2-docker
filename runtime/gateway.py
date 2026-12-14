"""WireGuard router and NFQUEUE supervisor. All nft state stays inside this netns."""
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import signal
import subprocess
import sys
import time

from policy import compile_profiles, check
from probe import resolve

STATE = Path("/state")
STATUS = STATE / "status.json"
PROC = Path("/proc/net/netfilter/nfnetlink_queue")
CLIENT = "10.77.0.254"
DENY = ("0.0.0.0/8,10.0.0.0/8,100.64.0.0/10,127.0.0.0/8,169.254.0.0/16,"
        "172.16.0.0/12,192.0.0.0/24,192.0.2.0/24,192.88.99.0/24,192.168.0.0/16,"
        "198.18.0.0/15,198.51.100.0/24,203.0.113.0/24,224.0.0.0/4,240.0.0.0/4")


def call(*args, data=None):
    return subprocess.run(args, input=data, capture_output=True, text=True, timeout=12, check=True).stdout.strip()


def queue_info():
    if not PROC.exists():
        return {}
    return {int(parts[0]): {"queued": int(parts[2]), "dropped": int(parts[5])+int(parts[6]),
                            "sequence": int(parts[7])}
            for line in PROC.read_text().splitlines() if (parts := line.split())}


def rules(primary, trial, ready):
    # Closed by default. Queue verdicts are only reached after all ACLs.
    qrules = []
    if ready:
        # Without a trial the diagnostic peer follows the deployed queue.
        for addr, q in [(f"!= {CLIENT}", primary), (CLIENT, trial or primary)]:
            if not q:
                continue
            for proto, ports, limit in [("tcp", "{ 80, 443 }", 20), ("udp", "443", 6)]:
                qrules.append(f'iifname "wg0" oifname "eth0" ip saddr {addr} {proto} dport {ports} '
                              f'ct original packets 1-{limit} counter queue num {q} bypass')
                qrules.append(f'iifname "eth0" oifname "wg0" ip daddr {addr} {proto} sport {ports} '
                              f'ct state established ct reply packets 1-{limit} counter queue num {q} bypass')
        qrules += ['iifname "wg0" oifname "eth0" ip saddr 10.77.0.0/24 counter accept',
                   'iifname "eth0" oifname "wg0" ct state established,related counter accept']
    protected = [str(ipaddress.IPv4Address(ip)) for ip in json.loads((STATE/"protected.json").read_text())]
    blocked = DENY + "".join("," + ip for ip in protected if ipaddress.IPv4Address(ip).is_global)
    nft = f"""add table inet z2
delete table inet z2
table inet z2 {{
 chain input {{
  type filter hook input priority filter; policy drop;
  iifname "lo" accept
  iifname "wg0" ip daddr 10.77.0.1 ct original proto-dst 53 meta l4proto {{ tcp, udp }} th dport 5353 accept
  iifname "eth0" udp dport 51820 accept
  iifname "eth0" ct state established,related accept
 }}
 chain output {{
  type filter hook output priority -150; policy accept;
  meta l4proto {{ tcp, udp }} th dport 53 oifname != "wg0" drop
 }}
 chain dns {{
  type nat hook prerouting priority dstnat; policy accept;
  iifname "wg0" ip daddr 10.77.0.1 meta l4proto {{ tcp, udp }} th dport 53 redirect to :5353
 }}
 chain forward {{
  type filter hook forward priority filter; policy drop;
  meta nfproto != ipv4 drop
  ct state invalid drop
  iifname "wg0" ip daddr {{ {blocked} }} counter drop
  iifname "wg0" meta l4proto {{ tcp, udp }} th dport 53 counter drop
  {chr(10).join(qrules)}
 }}
 chain nat {{
  type nat hook postrouting priority srcnat; policy accept;
  ip saddr 10.77.0.0/24 oifname "eth0" masquerade
 }}
}}
"""
    call("nft", "-c", "-f", "-", data=nft)
    call("nft", "-f", "-", data=nft)


def sync_peers():
    peers = json.loads((STATE/"peers.json").read_text())
    current = set(call("wg", "show", "wg0", "peers").split())
    desired = {}
    for peer in peers.values():
        key = peer["public"]
        addr = ipaddress.IPv4Address(peer["address"])
        check(re.fullmatch(r"[a-zA-Z0-9/+]{43}=", key) and
              ipaddress.IPv4Address("10.77.0.2") <= addr <= ipaddress.IPv4Address(CLIENT), "Invalid peer")
        desired[key] = str(addr) + "/32"
    check(len(set(desired.values())) == len(desired) == len(peers), "Duplicate peer")
    for key in current-set(desired):
        call("wg", "set", "wg0", "peer", key, "remove")
    for key, cidr in desired.items():
        call("wg", "set", "wg0", "peer", key, "allowed-ips", cidr)


def stop(p):
    if p and p.poll() is None:
        p.terminate()
        try:
            p.wait(timeout=2)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()


def spawn(config, q):
    args = compile_profiles(config, f"/run/profiles-{q}", q)
    call(*args, "--dry-run")
    proc = subprocess.Popen(args, stdin=subprocess.DEVNULL)
    try:
        for _ in range(60):
            if proc.poll() is not None:
                break
            if q in queue_info():
                return proc
            time.sleep(.05)
        raise RuntimeError(f"NFQUEUE {q} unavailable")
    except BaseException:
        stop(proc)
        raise


def fingerprint(name):
    return hashlib.sha256((STATE/name).read_bytes()).hexdigest()


def save(status):
    file = STATE / "status.tmp"
    file.write_text(json.dumps(status))
    file.replace(STATUS)


def main():
    save({"ready": False})
    if subprocess.run(["ip", "link", "show", "wg0"], capture_output=True).returncode == 0:
        call("ip", "link", "del", "wg0")
    rules(None, None, False)
    call("ip", "link", "add", "wg0", "type", "wireguard")
    call("ip", "address", "add", "10.77.0.1/24", "dev", "wg0")
    call("wg", "set", "wg0", "listen-port", "51820", "private-key", "/state/server.key")
    call("ip", "link", "set", "wg0", "mtu", "1360", "up")
    queues, children, versions = {}, {}, {}
    next_dns, dns = 0, False
    last_rules = None
    rejected = {}
    try:
        while True:
            if versions.get("peers") != fingerprint("peers.json"):
                new = fingerprint("peers.json")
                sync_peers()
                versions["peers"] = new
            for name, start in [("active", 220), ("trial", 222)]:
                digest = fingerprint(name+".json")
                if name in children and children[name].poll() is not None:
                    versions.pop(name, None)
                    queues.pop(name, None)
                if versions.get(name) == digest:
                    rejected.pop(name, None)
                    continue
                if rejected.get(name) == digest:
                    continue
                q = start+1 if queues.get(name) == start else start
                try:
                    config = json.loads((STATE/(name+".json")).read_text())
                    check(config or name == "trial", "Empty active policy")
                    child = spawn(config, q) if config else None
                except (ValueError, KeyError, TypeError, AttributeError, RuntimeError,
                        OSError, subprocess.SubprocessError) as err:
                    if name == "active" and name not in children:
                        raise
                    print("Rejected", name, digest[:10], type(err).__name__, flush=True)
                    rejected[name] = digest
                    continue
                rejected.pop(name, None)
                proposed = {**queues, name: q if config else None}
                try:
                    rules(proposed.get("active"), proposed.get("trial"), dns)
                except BaseException:
                    stop(child)
                    raise
                old = children.pop(name, None)
                if child:
                    children[name] = child
                queues, versions[name] = proposed, digest
                stop(old)
                print("Activated", name, digest[:10], queues[name], flush=True)
            if time.monotonic() >= next_dns:
                try:
                    resolve("example.org", port=5353)
                    dns = True
                except (ValueError, OSError, IndexError):
                    dns = False
                next_dns = time.monotonic() + (15 if dns else 2)
            current = (queues.get("active"), queues.get("trial"), dns)
            if current != last_rules:
                rules(*current)
                last_rules = current
            status = dict(ready=bool(dns and queues.get("active")), dns=dns, versions=versions, rejected=rejected,
                          queues=queues, counters=queue_info(), heartbeat=time.time())
            save(status)
            time.sleep(.5)
    finally:
        save({"ready": False})
        try:
            rules(None, None, False)
        finally:
            for proc in children.values():
                stop(proc)


if __name__ == "__main__":
    if sys.argv[1:] == ["health"]:
        report = json.loads(STATUS.read_text())
        sys.exit(0 if report.get("ready") and time.time()-report["heartbeat"] < 15 else 1)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    try:
        main()
    except subprocess.CalledProcessError as e:
        print("Gateway failed:", e.stderr, flush=True)
        sys.exit(1)
