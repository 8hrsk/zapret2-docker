"""Policy compiler for the pinned zapret2 v1.0.9 release."""
import ipaddress
import re
from pathlib import Path

PROTOCOLS = {
    "http": ("tcp", 80, "http", "http_req"),
    "tls": ("tcp", 443, "tls", "tls_client_hello"),
    "h3": ("udp", 443, "quic", "quic_initial"),
}
# 'default' follows config.default in the pinned release.
CATALOG = {
    "http": {
        "default": ["fake:blob=fake_default_http:tcp_md5", "multisplit:pos=method+2"],
        "split": ["multisplit:pos=method+2"],
    },
    "tls": {
        "default": ["fake:blob=fake_default_tls:tcp_md5:tcp_seq=-10000", "multidisorder:pos=1,midsld"],
        "split": ["multisplit:pos=1,midsld"],
    },
    "h3": {
        "default": ["fake:blob=fake_default_quic:repeats=6"],
        "light": ["fake:blob=fake_default_quic:repeats=2"],
    }
}


def check(condition, reason):
    if not condition:
        raise ValueError(reason)


def domain(value):
    check(isinstance(value, str) and 1 < len(value) <= 253 and "." in value
          and not value.split(".")[-1].isdigit()
          and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", x)
                  for x in value.split(".")), "Invalid domain")
    return value


def covers(entry, name):
    return name == entry.removeprefix("^") or (not entry.startswith("^") and name.endswith("." + entry))


def validate(services):
    check(isinstance(services, dict) and len(services) <= 64, "Invalid services")
    domains, networks = [], []
    for key, group in services.items():
        check(re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", key), "Invalid service ID")
        check(isinstance(group, dict) and set(group) == {"domains", "ips", "target", "profiles"}, key)
        names, ips = group["domains"], group["ips"]
        check(isinstance(names, list) and isinstance(ips, list) and 0 < len(names)+len(ips) <= 20000,
              f"{key}: empty or oversized lists")
        check(all(isinstance(x, str) for x in names+ips), "Lists must contain strings")
        for entry in names:
            domain(entry.removeprefix("^"))
            domains.append((key, entry))
        target = group["target"]
        check(isinstance(target, str), "Invalid target")
        if target:
            domain(target)
            check(any(covers(n, target) for n in names), "Probe must belong to the service hostlist")
        for cidr in ips:
            network = ipaddress.IPv4Network(cidr)
            check(network.prefixlen > 0, "Default route not allowed")
            networks.append((int(network.network_address), int(network.broadcast_address), key))
        check(isinstance(group["profiles"], dict) and group["profiles"], "Missing profiles")
        for proto, name in group["profiles"].items():
            check(proto in CATALOG and (name == "direct" or name in CATALOG[proto]), "Unknown profile")
    owners = {}
    for key, entry in domains:
        check(owners.setdefault(entry, key) == key, "Duplicate domain across services")
    for key, entry in domains:
        parts = entry.removeprefix("^").split(".")
        for i in range(len(parts)-1):
            check(owners.get(".".join(parts[i:]), key) == key, "Overlapping domains across services")
    high, owner = -1, None
    for start, end, key in sorted(networks):
        check(start > high or key == owner, "Overlapping IP lists")
        high, owner = max(high, end), key
    return services


def compile_profiles(services, folder, queue):
    validate(services)
    folder = Path(folder)
    folder.mkdir(mode=0o755, exist_ok=True)
    args = ["/opt/zapret2/nfq2/nfqws2", f"--qnum={queue}", "--uid=65534:65534",
            "--fwmark=0x40000000"]
    args.extend("--lua-init=@/opt/zapret2/lua/zapret-" + x + ".lua" for x in ("lib", "antidpi", "auto"))
    profiles = []
    for selector, option in (("domains", "hostlist"), ("ips", "ipset")):
        for key, group in sorted(services.items()):
            if not group[selector]:
                continue
            path = folder / (key + "." + selector)
            path.write_text("\n".join(group[selector]) + "\n")
            path.chmod(0o644)
            for proto, choice in sorted(group["profiles"].items()):
                transport, port, l7, payload = PROTOCOLS[proto]
                profile = [f"--filter-{transport}={port}", f"--filter-l7={l7}", f"--{option}={path}"]
                if choice != "direct":
                    profile += ["--payload=" + payload]
                    profile += ["--lua-desync=" + x for x in CATALOG[proto][choice]]
                profiles.append(profile)
    for i, profile in enumerate(profiles):
        if i:
            args.append("--new")
        args += profile
    return args
