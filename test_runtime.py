from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import deploy
from runtime.policy import CATALOG, compile_profiles, covers, validate


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.services = json.loads((deploy.ROOT / "services.json").read_text())
        self.control = self.services["control"]

    def test_builtin(self):
        self.assertIs(validate(self.services), self.services)

    def test_exact_and_suffix(self):
        self.assertTrue(covers("example.org", "www.example.org"))
        self.assertFalse(covers("^example.org", "www.example.org"))
        self.assertFalse(covers("example.org", "otherexample.org"))

    def test_empty_domains_and_ips(self):
        self.control.update(target="", domains=[])
        with self.assertRaises(ValueError):
            validate(self.services)

    def test_domain_overlap(self):
        self.services["youtube"]["domains"].append("example.org")
        with self.assertRaises(ValueError):
            validate(self.services)

    def test_ip_overlap(self):
        self.control["ips"] = ["192.0.2.0/24"]
        self.services["youtube"]["ips"] = ["192.0.2.7"]
        with self.assertRaises(ValueError):
            validate(self.services)

    def test_target_outside_list(self):
        self.control["target"] = "elsewhere.example.org"
        with self.assertRaises(ValueError):
            validate(self.services)

    def test_unknown_profile(self):
        for proto, choice in (("tls", "light"), ("h3", "split"), ("raw", "direct"),
                              ("tls", "--lua-init=@file"), ("tls", "split;exit")):
            self.control["profiles"] = {proto: choice}
            with self.assertRaises(ValueError):
                validate(self.services)

    def test_choice_isolated_per_protocol(self):
        self.control["profiles"] = {"tls": "split", "h3": "direct"}
        with tempfile.TemporaryDirectory() as d:
            args = compile_profiles({"control": self.control}, d, 222)
            self.assertIn("--qnum=222", args)
            self.assertIn("--filter-udp=443", args[:args.index("--new")])
            self.assertNotIn("--lua-desync="+CATALOG["tls"]["split"][0], args[:args.index("--new")])
            self.assertIn("--lua-desync="+CATALOG["tls"]["split"][0], args[args.index("--new"):])

    def test_union_compiled_as_two_profiles(self):
        self.control["ips"] = ["198.51.100.0/24"]
        with tempfile.TemporaryDirectory() as d:
            args = compile_profiles({"control": self.control}, d, 220)
            i = args.index("--new")
            self.assertIn("--hostlist=" + str(Path(d)/"control.domains"), args[:i])
            self.assertIn("--ipset=" + str(Path(d)/"control.ips"), args[i:])

    def test_invalid_key_cannot_create_file(self):
        with tempfile.TemporaryDirectory() as d, self.assertRaises(ValueError):
            compile_profiles({"../outside": self.control}, d, 220)

    def test_apply_rolls_back_after_failed_check(self):
        if not hasattr(__import__("os"), "fchmod"):
            self.skipTest("Linux transaction")
        with tempfile.TemporaryDirectory() as d, patch.object(deploy, "GATE", Path(d)), \
                patch.object(deploy, "diagnostic"), patch.object(deploy, "await_change"), \
                patch.object(deploy, "check_path", side_effect=[None, None, ValueError("unhealthy")]):
            old = deploy.encode(self.services)
            (Path(d)/"active.json").write_text(old)
            changed = deepcopy(self.services)
            changed["control"]["profiles"]["tls"] = "split"
            with self.assertRaisesRegex(ValueError, "unhealthy"):
                deploy.apply(changed)
            self.assertEqual((Path(d)/"active.json").read_text(), old)


if __name__ == "__main__":
    unittest.main()
