"""Host-side deployment and live checks. VPN keys never enter the image or argv."""
import contextlib
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import time
import tempfile

from runtime.policy import CATALOG, validate, check, domain

ROOT = Path(__file__).resolve().parent
LOCK = json.loads((ROOT / "release.lock.json").read_text())
BASE = Path(os.environ.get("Z2_STATE", ROOT / ".state")).resolve()
HOME = BASE / "service"
GATE = HOME / "gateway"
BUNDLE = BASE / (LOCK["tag"]+"-x86_64")
IMAGE = "z2-runtime:v1.0.9-1"
PORT = 51820
COMMANDS = ("up", "down", "status", "add", "remove", "qr", "live", "tune", "apply", "rollback")


def atomic(path, content, mode=0o600):
    path = Path(path)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(content.encode() if isinstance(content, str) else content)
        f.flush()
        os.fchmod(f.fileno(), mode)
        os.fsync(f.fileno())
    os.replace(f.name, path)


def encode(obj):
    return json.dumps(obj, indent=2, sort_keys=True) + "\n"


def load(file):
    return json.loads(file.read_text())


def call(args, data=None, timeout=40, quiet=False):
    p = subprocess.run(args, input=data, text=True, timeout=timeout, capture_output=True)
    if p.returncode:
        reason = "Command failed" if quiet else (p.stderr or p.stdout)[-1200:]
        raise ValueError(reason)
    return p.stdout.strip()


def compose(*args, capture=True, timeout=50, data=None):
    cmd = ["docker", "compose", "--project-directory", str(ROOT), "-f", str(ROOT/"compose.yaml"),
           "--profile", "test", *args]
    if capture:
        return call(cmd, data=data, timeout=timeout)
    subprocess.run(cmd, check=True, timeout=timeout)


def keypair():
    base = ["docker", "run", "--rm", "-i", "--network=none", "--read-only", "--cap-drop=ALL", IMAGE, "wg"]
    private = call(base + ["genkey"], quiet=True)
    public = call(base + ["pubkey"], private + "\n", quiet=True)
    return private, public


def init_state():
    for name in ("gateway", "probe", "clients", "resolver"):
        (HOME/name).mkdir(parents=True, mode=0o700, exist_ok=True)
    resolver = HOME / "resolver"
    resolver.chmod(0o755)
    if not (GATE/"server.key").exists():
        check(not (GATE/"peers.json").exists(), "Missing server key. Restore the backup.")
        secret, pub = keypair()
        atomic(GATE/"server.key", secret+"\n")
        atomic(HOME/"probe/server.pub", pub+"\n")
    check((HOME/"probe/server.pub").is_file(), "Missing server public key")
    if not (GATE/"peers.json").exists():
        secret, pub = keypair()
        atomic(HOME/"probe/key", secret+"\n")
        atomic(GATE/"peers.json", encode({"_probe": {"address": "10.77.0.254", "public": pub}}))
    if not (GATE/"active.json").exists():
        atomic(GATE/"active.json", encode(validate(load(ROOT/"services.json"))))
    atomic(GATE/"trial.json", "{}\n")
    protected = {a["local"] for item in json.loads(call(["ip", "-j", "-4", "addr"]))
                 for a in item["addr_info"]}
    atomic(GATE/"protected.json", encode(sorted(protected)))


def prepare(z2, offline):
    check(sys.platform == "linux" and z2.ARCH == "x86_64", "Для шлюза нужен Linux amd64")
    check(os.geteuid() == 0, "Используйте sudo ./z2 up для доступа к ключам и модулям ядра")
    if os.geteuid() == 0:
        for mod in ("wireguard", "nfnetlink_queue", "nft_queue", "nf_conntrack"):
            if not Path("/sys/module", mod).exists() and shutil.which("modprobe"):
                subprocess.run(["modprobe", mod], check=False)
    check(Path("/proc/net/netfilter/nfnetlink_queue").exists(),
          "NFQUEUE недоступна. Проверьте модули nfnetlink_queue и nft_queue в ядре Linux.")
    cache = BASE / ("lab-" + LOCK["tag"] + "-" + LOCK["dnscrypt_proxy"]["version"])
    cache.mkdir(parents=True, exist_ok=True)
    if not BUNDLE.exists():
        if not offline:
            z2.fetch(cache/"zapret2.tar.gz")
        z2.install(cache/"zapret2.tar.gz")
    z2.verify(BUNDLE)
    archive = cache/"dns.tar.gz"
    if not offline:
        z2.fetch(archive, LOCK["dnscrypt_proxy"])
    z2.check_archive(archive, LOCK["dnscrypt_proxy"])
    if offline:
        call(["docker", "image", "inspect", IMAGE, "--format", "{{.Id}}"])
    else:
        compose("build", "gateway", capture=False, timeout=900)
    init_state()
    with tarfile.open(archive, "r:gz") as t:
        for filename, mode in [("dnscrypt-proxy", 0o755), ("LICENSE", 0o644)]:
            atomic(HOME/"resolver"/filename, t.extractfile("linux-x86_64/"+filename).read(), mode)
    config = (ROOT/"tools/dnscrypt.toml").read_text().replace("127.0.0.1:5353", "10.77.0.1:5353")
    atomic(HOME/"resolver/dnscrypt.toml", config, 0o644)


def await_change(name, seconds=25):
    path = GATE/(name+".json")
    want = hashlib.sha256(path.read_bytes()).hexdigest()
    until = time.monotonic()+seconds
    while time.monotonic() < until:
        if (GATE/"status.json").exists():
            state = load(GATE/"status.json")
            if state.get("rejected", {}).get(name) == want:
                raise ValueError(f"Шлюз отклонил {name}, активные правила сохранены")
            if time.time()-state.get("heartbeat", 0) < 15 and state.get("versions", {}).get(name) == want:
                return state
        time.sleep(.4)
    raise ValueError("Шлюз не подтвердил изменение " + name)


def ready(seconds=5):
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        if (GATE/"status.json").exists():
            state = load(GATE/"status.json")
            if state.get("ready") and time.time()-state["heartbeat"] < 15:
                return state
        time.sleep(.5)
    raise ValueError("Шлюз не готов. Проверьте DNS, WireGuard и NFQUEUE командой status.")


def status():
    compose("ps", capture=False)
    if (GATE/"status.json").exists():
        state = load(GATE/"status.json")
        if time.time()-state.get("heartbeat", 0) > 15:
            state["ready"] = False
        state.pop("versions", None)
        print(encode(state))
    if (GATE/"peers.json").exists():
        for name, peer in load(GATE/"peers.json").items():
            if name != "_probe":
                print(name, peer["address"])


def manage_peer(args):
    check(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,30}", args.name), "Недопустимое имя")
    file = HOME/"clients"/(args.name+".conf")
    peers = load(GATE/"peers.json")
    if args.command == "qr":
        check(sys.stdout.isatty() and args.name in peers, "Нужны локальный терминал и существующий клиент")
        print(call(["docker","run","--rm","-i","--cap-drop=ALL","--network=none", IMAGE,
                    "qrencode","-t","ANSIUTF8"], data=file.read_text(), quiet=True))
        return
    if args.command == "add":
        ready()
        check(args.name not in peers and not file.exists(), "Такое устройство уже существует")
        try:
            ipaddress.IPv4Address(args.endpoint)
        except ValueError:
            domain(args.endpoint)
        used = {peer["address"] for peer in peers.values()}
        addr = next((f"10.77.0.{i}" for i in range(2,254) if f"10.77.0.{i}" not in used), None)
        check(addr, "Подсеть заполнена")
        private, public = keypair()
        conf = (f"[Interface]\nPrivateKey = {private}\nAddress = {addr}/32, fd77::{addr.split('.')[-1]}/128\n"
                f"DNS = 10.77.0.1\nMTU = 1360\n\n[Peer]\nPublicKey = {(HOME/'probe/server.pub').read_text().strip()}\n"
                f"Endpoint = {args.endpoint}:{PORT}\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n")
        peers[args.name] = {"address": addr, "public": public}
        atomic(file, conf)
    else:
        check(args.name in peers, "Устройство не найдено")
        del peers[args.name]
    old = (GATE/"peers.json").read_bytes()
    try:
        atomic(GATE/"peers.json", encode(peers))
        await_change("peers")
    except BaseException:
        if args.command == "add":
            atomic(GATE/"peers.json", old)
            file.unlink(missing_ok=True)
        raise
    if args.command == "remove":
        file.unlink(missing_ok=True)
        print("Ключ отозван")
    else:
        print("Профиль сохранён (0600):", file)


@contextlib.contextmanager
def diagnostic():
    ready()
    try:
        atomic(GATE/"trial.json", "{}\n")
        await_change("trial")
        compose("up","-d","--no-deps","--force-recreate","probe")
        for _ in range(25):
            try:
                compose("exec","-T","probe","test","-f","/run/ready")
                break
            except ValueError:
                time.sleep(.4)
        else:
            raise ValueError("Диагностический клиент не запустился")
        yield
    finally:
        atomic(GATE/"trial.json", "{}\n")
        compose("rm", "-s", "-f", "probe")
        await_change("trial")


def probe(*args):
    return compose("exec", "-T", "probe", "python3", "probe.py", *args, timeout=35)


def measure(target, addr, proto):
    checks = ["tls12", "tls13"] if proto == "tls" else [proto]
    samples = [json.loads(probe("fetch", target, addr, check_name)) for check_name in checks]
    return max(s["ms"] for s in samples) if all("ms" in s for s in samples) else None


def check_path(trial=False):
    channel = "trial" if trial else "active"
    state = ready()
    queue = state["queues"][channel]
    check(queue is not None, "Нет активной очереди")
    def seq():
        rows = compose("exec","-T","gateway","cat","/proc/net/netfilter/nfnetlink_queue")
        for line in rows.splitlines():
            fields = line.split()
            if int(fields[0]) == queue:
                return int(fields[7])
        raise ValueError("Исчезла очередь NFQUEUE")
    before = seq()
    print(probe("test"))
    count = seq()-before
    check(count > 0, "Контрольное соединение не прошло через nfqws2")
    print(f"NFQUEUE {queue} • прирост счётчика {count}")


def apply(services, verify_target=None):
    check(services, "Пустая конфигурация")
    validate(services)
    old = (GATE/"active.json").read_bytes()
    with diagnostic():
        check_path()
        atomic(GATE/"trial.json", encode(services))
        await_change("trial")
        check_path(trial=True)
        if verify_target:
            target, proto = verify_target
            check(measure(target, probe("resolve", target), proto) is not None,
                  "Сервис недоступен с итоговым профилем")
        atomic(GATE/"previous.json", old)
        try:
            atomic(GATE/"active.json", encode(services))
            await_change("active")
            atomic(GATE/"trial.json", "{}\n")
            await_change("trial")
            check_path()
            if verify_target:
                check(measure(target, probe("resolve", target), proto) is not None,
                      "Регрессия после применения, выполнен откат")
        except BaseException:
            atomic(GATE/"active.json", old)
            await_change("active")
            raise
    print("Профили применены")


def tune(args, z2):
    services = load(GATE/"active.json")
    check(args.service in services, "Неизвестный сервис")
    group = services[args.service]
    check(group["target"] and args.protocol in group["profiles"], "Нужны тестовый домен и протокол сервиса")
    target, proto = group["target"], args.protocol
    results = {}
    winner = None
    with diagnostic():
        check_path()
        addr = probe("resolve", target)
        for option in ("direct", *CATALOG[proto]):
            trial = {args.service: {**group, "profiles": {proto: option}}}
            atomic(GATE/"trial.json", encode(trial))
            await_change("trial")
            times = []
            for _ in range(5):
                ready()
                times.append(measure(target, addr, proto))
            results[option] = times
            print(option, times, flush=True)
            if option == "direct" and sum(t is not None for t in times) >= 4 and not args.all:
                break
        probe("resolve", target, "tcp")
        winner = z2.select({"runs": results, "protocol": proto})
        print("Рекомендация:", winner)
        atomic(HOME/"last-test.json", encode(dict(service=args.service, protocol=proto, runs=results,
                                                  choice=winner, time=int(time.time()))))
    if args.apply and winner in results and winner != group["profiles"][proto]:
        group["profiles"][proto] = winner
        apply(services, (target, proto))


def configure(sub):
    sub.add_parser("up", help="Установить и запустить шлюз Linux").add_argument(
        "--offline", action="store_true", help="Использовать локальные образ и архивы")
    for cmd, desc in (("down", "Остановить шлюз, сохранить ключи"), ("status", "Состояние и устройства"),
                      ("live", "Проверка из диагностического VPN-клиента"),
                      ("rollback", "Вернуть предыдущую конфигурацию")):
        sub.add_parser(cmd, help=desc)
    for cmd, desc in (("add", "Создать профиль WireGuard"), ("remove", "Отозвать профиль устройства"),
                      ("qr", "Показать секретный QR-код в терминале")):
        p = sub.add_parser(cmd, help=desc)
        p.add_argument("name")
        if cmd == "add":
            p.add_argument("endpoint")
    sub.add_parser("apply", help="Проверить и применить JSON сервисов").add_argument("file", type=Path)
    p = sub.add_parser("tune", help="Подобрать стратегию для сервиса и протокола")
    p.add_argument("service")
    p.add_argument("protocol", choices=CATALOG)
    p.add_argument("--all", action="store_true", help="Сравнить все варианты даже при успехе direct")
    p.add_argument("--apply", action="store_true", help="Применить победивший профиль после проверки")


def run(args, z2):
    if sys.platform != "linux":
        raise ValueError("Для шлюза нужен Linux")
    import fcntl
    os.umask(0o077)
    os.environ.update(Z2_HOME=str(HOME), Z2_BUNDLE=str(BUNDLE), Z2_PORT=str(PORT))
    BASE.mkdir(parents=True, exist_ok=True, mode=0o700)
    with (BASE/"deploy.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        cmd = args.command
        if cmd == "up":
            prepare(z2, args.offline)
            atomic(GATE/"status.json", encode({"ready": False}))
            # Replace namespace owner and sidecars as a unit.
            compose("up","-d","--no-build","--force-recreate","gateway","resolver",capture=False,timeout=100)
            await_change("active", 45)
            ready(45)
            print("WireGuard, DNS и NFQUEUE готовы. Проверьте клиентский путь командой live.")
        elif cmd == "down":
            compose("down", capture=False)
            if GATE.exists():
                atomic(GATE/"status.json", encode({"ready": False}))
        elif cmd == "status":
            status()
        elif cmd in ("add","remove","qr"):
            manage_peer(args)
        elif cmd == "live":
            with diagnostic():
                check_path()
        elif cmd == "tune":
            tune(args, z2)
        elif cmd in ("apply", "rollback"):
            apply(load(args.file if cmd == "apply" else GATE/"previous.json"))
