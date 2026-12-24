"""Unit tests of deploy.py's pure parts: python3 -m unittest discover -s scripts/tests"""
import importlib.util
import pathlib
import sys
import unittest

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("deploy", HERE.parent / "deploy.py")
deploy = importlib.util.module_from_spec(spec)
sys.modules["deploy"] = deploy  # dataclasses look their module up
spec.loader.exec_module(deploy)


class OriginRules(unittest.TestCase):
    def test_allow_the_gateway_then_deny_the_rest(self):
        allow, deny = deploy.origin_rules("rg-app", "nsg-app", ["443", "8080"], ["20.1.2.3/32"], 100, "sub-1")
        self.assertEqual(allow[:7], ["az", "network", "nsg", "rule", "create", "--name", "wafi-allow-gateway"])
        self.assertIn("Allow", allow)
        self.assertEqual(allow[allow.index("--priority") + 1], "100")
        sources = allow[allow.index("--source-address-prefixes") + 1:allow.index("--resource-group")]
        self.assertEqual(sources, ["20.1.2.3/32"])
        ports = allow[allow.index("--destination-port-ranges") + 1:allow.index("--subscription")]
        self.assertEqual(ports, ["443", "8080"])
        self.assertEqual(deny[deny.index("--priority") + 1], "110")
        self.assertIn("Deny", deny)
        self.assertEqual(deny[deny.index("--source-address-prefixes") + 1], "*")
        self.assertEqual(deny[deny.index("--subscription") + 1], "sub-1")

    def test_load_balancer_probes(self):
        allow, _ = deploy.origin_rules("rg", "nsg", ["443"], ["10.0.0.4/32"], load_balancer=True)
        self.assertIn("AzureLoadBalancer", allow)
        self.assertNotIn("--subscription", allow)

    def test_bad_input(self):
        with self.assertRaises(SystemExit):
            deploy.origin_rules("rg", "nsg", ["https"], ["1.2.3.4/32"])
        with self.assertRaises(SystemExit):
            deploy.origin_rules("rg", "nsg", ["443"], [])


if __name__ == "__main__":
    unittest.main()


class Ddos(unittest.TestCase):
    def test_on_and_off(self):
        on = deploy.ddos_command("rg-gw", "wafi-gw-pip", True, "sub-1")
        self.assertEqual(on[:4], ["az", "network", "public-ip", "update"])
        self.assertEqual(on[on.index("--ddos-protection-mode") + 1], "Enabled")
        self.assertEqual(on[on.index("--name") + 1], "wafi-gw-pip")
        off = deploy.ddos_command("rg-gw", "wafi-gw-pip", False)
        self.assertEqual(off[off.index("--ddos-protection-mode") + 1], "Disabled")
        self.assertNotIn("--subscription", off)

    def test_enabling_needs_consent(self):
        class Env:
            gateway = {"resource_group": "rg", "subscription": "s"}
        args = type("Args", (), {"action": "enable", "yes": False, "dry_run": False})()
        with self.assertRaises(SystemExit) as stop:
            deploy.ddos(Env(), args)
        self.assertIn("US$199", str(stop.exception))


class GatewayParams(unittest.TestCase):
    def test_instances_zones_and_balancer(self):
        class Env:
            gateway = {"location": "japaneast", "dns_label": "edge", "instances": 3, "zones": [1, 2, 3],
                       "load_balancer": "standard", "name": "fleet-gw"}
            cfg = {"deployer_cidrs": ["1.2.3.4/32"]}

            def ssh_key(self):
                return pathlib.Path(__file__)

        original = pathlib.Path.read_text
        pathlib.Path.read_text = lambda self: "ssh-ed25519 AAAA test"
        try:
            params = deploy.gateway_params(Env())
        finally:
            pathlib.Path.read_text = original
        self.assertEqual(params["instanceCount"], 3)
        self.assertEqual(params["zones"], ["1", "2", "3"])
        self.assertEqual(params["loadBalancer"], "standard")
        self.assertEqual(params["name"], "fleet-gw")
