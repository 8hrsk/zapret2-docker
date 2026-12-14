"""zapret2-docker compatibility, encrypted DNS and egress tests."""
import argparse
import gzip
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import shutil
import statistics
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import uuid

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import deploy
LOCK = json.loads((ROOT / "release.lock.json").read_text())
TAG = LOCK["tag"]
STATE = Path(os.environ.get("Z2_STATE", ROOT / ".state")).resolve()
ARCH = {"x86_64": "x86_64", "aarch64": "arm64", "arm64": "arm64"}.get(platform.machine())
RELEASE = STATE / (TAG + "-" + str(ARCH))
LUA = ["--lua-init=@lua/zapret-" + name + ".lua" for name in ("lib", "antidpi", "auto")]


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(256 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def check_archive(archive, lock=LOCK):
    require(archive.stat().st_size == lock["size"] and digest(archive) == lock["sha256"],
            "Размер или SHA-256 архива не совпадает. Установка отменена.")


def fetch(path, lock=LOCK):
    if path.exists():
        check_archive(path, lock)
        print("Проверен локальный архив", path, flush=True)
        return
    print("Загрузка", lock["url"], flush=True)
    with tempfile.TemporaryDirectory(dir=path.parent) as folder:
        temp = Path(folder) / "download"
        with urllib.request.urlopen(lock["url"], timeout=45) as src, temp.open("xb") as out:
            require(src.url.startswith("https://"), "Ожидался HTTPS")
            out.write(src.read(lock["size"] + 1))
        check_archive(temp, lock)
        os.link(temp, path)
    print("SHA-256 совпал", path, flush=True)


def unpack(archive, target):
    check_archive(archive)
    prefix = "zapret2-" + TAG + "/"
    with tarfile.open(archive, "r:gz") as t:
        for item in t:
            if item.isdir():
                continue
            require(item.isfile() and item.name.startswith(prefix), "Неожиданный тип или путь")
            name = item.name[len(prefix):]
            dest = target / name
            require(dest.resolve().is_relative_to(target.resolve()), "Выход за каталог")
            if name.startswith("binaries/"):
                if not name.startswith("binaries/linux-" + ARCH + "/"):
                    continue
                dest = target / {"nfqws2": "nfq2/nfqws2", "mdig": "mdig/mdig",
                                 "ip2net": "ip2net/ip2net"}[dest.name]
            elif name.split("/")[0] not in ("lua", "common", "files", "blockcheck2.d",
                                             "blockcheck2.sh", "config.default", "ipset") and name != "docs/LICENSE.txt":
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            with t.extractfile(item) as src, dest.open("xb") as out:
                shutil.copyfileobj(src, out)
            dest.chmod(0o755 if item.mode & 0o111 or name.startswith("binaries/") else 0o644)
    target.chmod(0o755)
    for folder in target.rglob("*"):
        if folder.is_dir():
            folder.chmod(0o755)


def tree_hash(base):
    h = hashlib.sha256()
    for path in sorted(base.rglob("*")):
        require(not path.is_symlink(), "Ссылка в установленном комплекте")
        if path.is_file():
            h.update(path.relative_to(base).as_posix().encode() + b"\0" + digest(path).encode())
    return h.hexdigest()


def verify(base):
    require(platform.system() == "Linux" and ARCH, "Нужен Linux x86_64 или arm64")
    require(base.is_dir() and not base.is_symlink(), "Сначала выполните ./z2 install")
    require(tree_hash(base) == LOCK["tree"][ARCH], "Комплект отличается от эталона. Проверьте каталог " + str(base))


def nfq(base, *options):
    r = subprocess.run(["./nfq2/nfqws2", *options], cwd=base, stdin=subprocess.DEVNULL,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=15,
                       env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
    require(r.returncode == 0, r.stdout[-1600:] or f"nfqws2 завершился с кодом {r.returncode}")
    return r.stdout


def install(archive=None):
    require(platform.system() == "Linux" and ARCH, "Нужен Linux x86_64 или arm64")
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not RELEASE.exists():
        with tempfile.TemporaryDirectory(dir=STATE) as folder:
            temp = Path(folder)
            blob = temp / "release.tar.gz"
            if archive:
                shutil.copyfile(archive, blob)
            else:
                fetch(blob)
            staging = temp / "bundle"
            unpack(blob, staging)
            smoke(staging)
            staging.rename(RELEASE)
    else:
        smoke(RELEASE)
    print("Комплект готов:", RELEASE)


def normalize(lines, kind):
    result = set()
    for n, line in enumerate(lines, 1):
        value = line.strip()
        if not value or value.startswith("#"):
            continue
        if kind == "domains":
            exact = value.startswith("^")
            domain = value[int(exact):].lower().removesuffix(".")
            require(0 < len(domain) <= 253 and "." in domain and not domain.split(".")[-1].isdigit()
                    and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", l)
                            for l in domain.split(".")), f"Строка {n}. Нужен домен ASCII или Punycode")
            result.add(("^" if exact else "") + domain)
        else:
            net = ipaddress.ip_network(value, strict=True)
            require(net.version == 4 and net.prefixlen > 0, f"Строка {n}. Нужен IPv4, кроме /0")
            result.add(str(net))
    require(result, "Пустой список. Профиль без ограничений создавать нельзя.")
    return sorted(result)


def smoke(base=RELEASE):
    verify(base)
    version = nfq(base, "--version").strip()
    require(f"version {TAG} ({LOCK['commit']}) lua_compat_ver {LOCK['lua_compat_ver']}" in version,
            "Не совпала версия бинарника или Lua API")
    print(version)
    # Only the pinned Lua sources are loaded. No user snippets or packet capture.
    nfq(base, "--interpreter", *LUA, "--lua-init=assert(fake and multisplit and multidisorder and circular)")
    print("OK  Lua инициализирована, функции доступны")
    config = (base / "config.default").read_text()
    raw = config.split('NFQWS2_OPT="', 1)[1].split('"', 1)[0].split()
    require(raw.count("--new") == 2, "Изменился формат config.default")
    with tempfile.TemporaryDirectory() as folder:
        # nfqws2 drops privileges before reopening these public example lists.
        Path(folder).chmod(0o755)
        libs = []
        for opt in LUA:
            src = base / opt.split("@", 1)[1]
            dst = Path(folder) / src.name
            shutil.copyfile(src, dst)
            dst.chmod(0o644)
            libs.append("--lua-init=@" + str(dst))
        for kind, option in [("domains", "--hostlist"), ("ips", "--ipset")]:
            fixture = ROOT / "examples" / (kind + ".txt")
            path = Path(folder) / "list.txt"
            path.write_text("\n".join(normalize(fixture.read_text().splitlines(), kind)) + "\n")
            path.chmod(0o644)
            args = [option + "=" + str(path) if s in ("<HOSTLIST>", "<HOSTLIST_NOAUTO>") else s for s in raw]
            nfq(base, "--dry-run", "--qnum=220", *libs, *args)
            print("OK  HTTP, TLS, QUIC •", option, "• проверка аргументов и файлов")
    print("Пакеты не перехватывались. Доступность сервисов не проверялась.")


def container_test():
    verify(RELEASE)
    env = dict(os.environ, Z2_BUNDLE=str(RELEASE))
    command = ["docker", "compose", "-f", str(ROOT / "compose.check.yaml")]
    for args in (["config", "-q"], ["build", "check"], ["run", "--rm", "-T", "check"]):
        subprocess.run(command + args, env=env, check=True, timeout=180)


def dns_test():
    cache = STATE / ("lab-" + TAG + "-" + LOCK["dnscrypt_proxy"]["version"])
    cache.mkdir(parents=True, mode=0o700, exist_ok=True)
    fetch(cache / "zapret2.tar.gz")
    fetch(cache / "dns.tar.gz", LOCK["dnscrypt_proxy"])
    env = dict(os.environ, Z2_LAB_CACHE=str(cache))
    command = ["docker", "compose", "-p", "z2lab-" + uuid.uuid4().hex[:12],
               "-f", str(ROOT / "compose.lab.yaml")]
    subprocess.run(command + ["config", "-q"], env=env, check=True, timeout=30)
    try:
        subprocess.run(command + ["run", "--rm", "-T", "paired"], env=env, check=True, timeout=180)
    finally:
        subprocess.run(command + ["down", "--timeout", "4"], env=env, check=True, timeout=40)


def doctor():
    print(platform.system(), platform.release(), platform.machine(), "• zapret2", TAG)
    if RELEASE.exists():
        verify(RELEASE)
        print("OK  Файлы релиза")
    else:
        print("Комплект ещё не установлен")
    for args in (["docker", "compose", "version"], ["docker", "version", "--format", "{{.Server.Version}}"]):
        try:
            r = subprocess.run(args, timeout=8, capture_output=True, text=True)
            print(" ".join(args[:2]), r.stdout.strip() if r.returncode == 0 else "недоступен")
        except (OSError, subprocess.TimeoutExpired):
            print(" ".join(args[:2]), "недоступен")
    proc, boot = Path("/proc/config.gz"), Path("/boot/config-" + platform.release())
    if proc.is_file():
        with gzip.open(proc, "rt") as f:
            config = f.read()
    elif boot.is_file():
        config = boot.read_text()
    else:
        print("Конфигурация ядра недоступна")
        config = ""
    for key in ("WIREGUARD", "NF_TABLES", "NETFILTER_NETLINK_QUEUE", "NFT_QUEUE", "NF_NAT", "NF_CONNTRACK"):
        match = re.search("^CONFIG_" + key + "=([ym])$", config, re.M)
        print(key, {"y": "в ядре", "m": "модуль, проверить загрузку"}[match[1]] if match
              else "ОТКЛЮЧЕНО" if f"# CONFIG_{key} is not set" in config else "неизвестно")
    print("Справочная проверка. Нужен отдельный тест очереди в сетевом пространстве Docker.")


def select(row):
    if row["protocol"] == "rtc":
        return "нужна проверка голоса"
    if row.get("status", "ok") != "ok":
        return "оставить текущую конфигурацию"
    runs = row["runs"]
    require("direct" in runs, "Нет контрольной серии")
    candidates = []
    for name, times in runs.items():
        require(len(times) == 5 and all(t is None or (type(t) in (float, int) and 0 < t <= 30000)
                                       for t in times), "Нужны пять замеров в мс или null")
        good = [t for t in times if t is not None]
        if len(good) >= 4:
            if name == "direct":
                return "direct"
            candidates.append((-len(good), statistics.median(good), name))
    return min(candidates)[2] if candidates else "оставить текущую конфигурацию"


MENU = [
    ("doctor", "Диагностика хоста"),
    ("install", "Установить и проверить релиз"),
    ("test", "Проверить Lua и профили"),
    ("manage", "Устройства, профили и состояние"),
    ("dns-test", "DoH + проверка zapret2 в Docker"),
    ("network-test", "Внешний IP хоста и Docker • HTTPS/UDP"),
    ("up", "Установить и запустить шлюз Linux"),
    ("live", "Проверить VPN, DNS и HTTPS"),
    ("tune", "Подбор настроек сервиса"),
]


def menu():
    labels = [label for _, label in MENU]
    title = f"zapret2-docker  /  {TAG}  •  MVP"
    if sys.stdin.isatty() and sys.stdout.isatty() and os.environ.get("TERM", "dumb") != "dumb":
        try:
            import curses
        except ImportError:
            pass
        else:
            def choose(screen):
                current = 0
                try:
                    curses.curs_set(0)
                except curses.error:
                    pass
                while True:
                    screen.erase()
                    height, width = screen.getmaxyx()
                    if height < len(labels) + 7 or width < 52:
                        return None
                    screen.addstr(1, 2, title, curses.A_BOLD)
                    for i, label in enumerate(labels):
                        screen.addstr(3+i, 2, f" {i+1}   {label:<35}",
                                      curses.A_REVERSE if current == i else curses.A_NORMAL)
                    screen.addstr(4 + len(labels), 2, "↑ ↓ выбор    Enter открыть    0 выход")
                    key = screen.getch()
                    if key in (ord("0"), ord("q"), 27):
                        return "0"
                    if ord("1") <= key <= ord("0") + len(labels):
                        return chr(key)
                    if key in (10, 13, curses.KEY_ENTER):
                        return str(current + 1)
                    if key in (curses.KEY_UP, curses.KEY_DOWN):
                        current = (current + (1 if key == curses.KEY_DOWN else -1)) % len(labels)
            try:
                choice = curses.wrapper(choose)
                if choice is not None:
                    return choice
            except curses.error:
                pass
    print("\n", title)
    for i, label in enumerate(labels, 1):
        print(f" {i}  {label}")
    print(" 0  Выход")
    return input(" › ").strip()


def network_test(show_ip=False):
    flags = ["--show-ip"] if show_ip else []
    subprocess.run([sys.executable, "-I", str(ROOT / "tools" / "egress.py"), *flags], check=True)


def manage():
    print(" 1  Состояние и список устройств\n 2  Добавить устройство\n 3  Показать QR-код"
          "\n 4  Отозвать ключ\n 5  Применить файл профилей\n 6  Вернуть предыдущие профили"
          "\n 7  Остановить шлюз\n 0  Назад")
    key = input(" › ").strip()
    if key not in tuple("1234567"):
        return
    cmd = ("status", "add", "qr", "remove", "apply", "rollback", "down")[int(key)-1]
    args = argparse.Namespace(command=cmd)
    if cmd in ("add", "qr", "remove"):
        args.name = input("Имя устройства (латиница): ").strip()
    if cmd == "add":
        args.endpoint = input("IPv4 или домен сервера без порта: ").strip().lower()
    if cmd == "apply":
        args.file = Path(input("Путь к файлу JSON [services.json]: ").strip() or "services.json")
    if cmd in ("remove", "rollback", "down", "apply", "qr"):
        if cmd == "qr":
            print("QR-код содержит секретный ключ и останется в истории терминала.")
        if input("Продолжить? [y/N] ").strip().lower() not in ("y", "д", "да"):
            return
    deploy.run(args, sys.modules[__name__])


def run(args):
    if args.command in deploy.COMMANDS:
        return deploy.run(args, sys.modules[__name__])
    if args.command == "fetch":
        fetch(args.file)
        return
    if args.command == "check":
        for line in normalize(args.file.read_text().splitlines(), args.kind):
            print(line)
        return
    actions = {"install": lambda: install(getattr(args, "archive", None)), "doctor": doctor, "manage": manage,
               "test": smoke, "container-test": container_test, "dns-test": dns_test,
               "network-test": lambda: network_test(getattr(args, "show_ip", False))}
    if args.command:
        actions[args.command]()
        return
    while True:
        key = menu()
        if key == "0":
            return
        if key in {str(n+1) for n in range(len(MENU))}:
            try:
                name = MENU[int(key) - 1][0]
                if name in deploy.COMMANDS:
                    params = argparse.Namespace(command=name, offline=False)
                    if name == "up":
                        params.offline = input("Использовать локальный образ и кеш? [y/N] ").strip().lower() in ("y", "д", "да")
                    if name == "tune":
                        params.service = input("Сервис (control, youtube, discord): ").strip()
                        params.protocol = input("Протокол (tls, h3, http): ").strip()
                        params.all = False
                        params.apply = input("Применить успешный результат? [y/N] ").strip().lower() in ("y", "д", "да")
                    deploy.run(params, sys.modules[__name__])
                else:
                    actions[name]()
            except ERRORS as e:
                print("Ошибка:", e)
            if sys.stdin.isatty():
                input("\nНажмите Enter для возврата в меню ")


ERRORS = (OSError, ValueError, KeyError, TypeError, AttributeError, tarfile.TarError, subprocess.SubprocessError)
if __name__ == "__main__":
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command")
    deploy.configure(sub)
    sub.add_parser("fetch").add_argument("file", type=Path)
    sub.add_parser("network-test").add_argument("--show-ip", action="store_true",
        help="Показать внешние IP без маскировки")
    sub.add_parser("install").add_argument("--archive", type=Path, help="Локальный архив релиза")
    for cmd in ("doctor", "test", "container-test", "dns-test"):
        sub.add_parser(cmd)
    check = sub.add_parser("check")
    check.add_argument("kind", choices=("domains", "ips"))
    check.add_argument("file", type=Path)
    try:
        run(parser.parse_args())
    except ERRORS as err:
        sys.exit("Ошибка: " + str(err))
    except (EOFError, KeyboardInterrupt):
        sys.exit(130)
