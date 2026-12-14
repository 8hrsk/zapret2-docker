import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

import z2


class Lab(unittest.TestCase):
    def test_domain_rules(self):
        self.assertEqual(z2.normalize(["# note", "EXAMPLE.org.", "example.org", "^A.example.org"], "domains"),
                         ["^a.example.org", "example.org"])

    def test_invalid_names(self):
        for name in ("*.example.com", "example..org", "https://a.com", "127.0.0.1",
                     "-bad.net", "x.org;echo", "a.org\nb.org", "!example.com"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                z2.normalize([name], "domains")

    def test_ip_rules(self):
        self.assertEqual(z2.normalize(["192.0.2.1", "192.0.2.1/32"], "ips"), ["192.0.2.1/32"])
        for value in ("::1", "0.0.0.0/0", "192.0.2.1/24", "192.0.2.258"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                z2.normalize([value], "ips")

    def test_empty(self):
        for kind in ("ips", "domains"):
            with self.assertRaises(ValueError):
                z2.normalize(["", "# none"], kind)

    def test_direct(self):
        self.assertEqual(z2.select(dict(protocol="tls", runs=dict(direct=[90]*4+[None], a=[1]*5))), "direct")

    def test_success_then_median(self):
        row = dict(protocol="tls", runs=dict(direct=[None]*5, a=[1]*4+[None], b=[9]*5, c=[8]*4+[1000]))
        self.assertEqual(z2.select(row), "c")

    def test_do_not_guess(self):
        for row in [dict(protocol="rtc"), dict(protocol="quic", status="unsupported"),
                    dict(protocol="tls", runs=dict(direct=[None]*5, a=[10]*3+[None]*2))]:
            self.assertIn(z2.select(row), ["нужна проверка голоса", "оставить текущую конфигурацию"])

    def test_incomplete(self):
        for runs in [dict(a=[1]*5), dict(direct=[None]), dict(direct=[-1]*5)]:
            with self.assertRaises(ValueError):
                z2.select(dict(protocol="tls", runs=runs))

    def test_bad_archive(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            f = base / "bad.tar.gz"
            f.write_bytes(b"invalid")
            with patch.dict(z2.LOCK, size=f.stat().st_size), self.assertRaisesRegex(ValueError, "SHA-256"):
                z2.unpack(f, base / "bundle")
            self.assertFalse((base / "bundle").exists())

    def test_tree_changed(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p / "a").write_bytes(b"one")
            original = z2.tree_hash(p)
            (p / "a").write_bytes(b"two")
            self.assertNotEqual(original, z2.tree_hash(p))


if __name__ == "__main__":
    unittest.main()
