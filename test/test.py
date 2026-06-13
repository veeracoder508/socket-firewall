"""
SFW Test Suite
--------------
Run with:  python tests.py
"""

import json
import os
import socket
import tempfile
import threading
import time
import unittest

from sfw.rules_engine import RulesEngine, Decision
from sfw.logger import log_info, log_allowed, log_blocked


# ── Helpers ───────────────────────────────────────────────────────────────────

def make_rules_file(data: dict) -> str:
    """Write a temporary rules.json and return its path."""
    f = tempfile.NamedTemporaryFile(
        mode="w", suffix=".json", delete=False, encoding="utf-8"
    )
    json.dump(data, f)
    f.close()
    return f.name


SAMPLE_RULES = {
    "firewall_settings": {"default_policy": "allow", "max_connections_per_ip": 5},
    "blocklist": {
        "ips": ["10.0.0.1", "10.0.0.0/24"],
        "ports": [22, 445],
        "keywords": ["malware", "exploit-payload"],
    },
    "allowlist": {"ips": ["127.0.0.1"]},
}


# ── Rules Engine Tests ────────────────────────────────────────────────────────

class TestRulesEngine(unittest.TestCase):
    def setUp(self):
        self.path = make_rules_file(SAMPLE_RULES)
        self.engine = RulesEngine(rules_path=self.path)

    def tearDown(self):
        os.unlink(self.path)

    def test_allowlist_ip_passes(self):
        d = self.engine.evaluate("127.0.0.1", 80)
        self.assertTrue(d.allowed)
        self.assertEqual(d.reason, "allowlist")

    def test_blocked_exact_ip(self):
        d = self.engine.evaluate("10.0.0.1", 80)
        self.assertFalse(d.allowed)
        self.assertIn("10.0.0.1", d.reason)

    def test_blocked_cidr(self):
        d = self.engine.evaluate("10.0.0.99", 80)
        self.assertFalse(d.allowed)
        self.assertIn("network", d.reason)

    def test_blocked_port(self):
        d = self.engine.evaluate("8.8.8.8", 22)
        self.assertFalse(d.allowed)
        self.assertIn("22", d.reason)

    def test_default_allow(self):
        d = self.engine.evaluate("1.2.3.4", 80)
        self.assertTrue(d.allowed)
        self.assertEqual(d.reason, "default allow")

    def test_default_deny(self):
        rules = {**SAMPLE_RULES}
        rules["firewall_settings"] = {**rules["firewall_settings"], "default_policy": "deny"}
        path = make_rules_file(rules)
        engine = RulesEngine(rules_path=path)
        d = engine.evaluate("1.2.3.4", 80)
        self.assertFalse(d.allowed)
        os.unlink(path)

    def test_dpi_clean_payload(self):
        result = self.engine.inspect_payload(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
        self.assertIsNone(result)

    def test_dpi_malicious_payload(self):
        result = self.engine.inspect_payload(b"GET /bad?q=malware HTTP/1.1\r\n")
        self.assertEqual(result, "malware")

    def test_dpi_case_insensitive(self):
        result = self.engine.inspect_payload(b"EXPLOIT-PAYLOAD detected")
        self.assertEqual(result, "exploit-payload")

    def test_hot_reload(self):
        # Change default policy on disk and reload
        updated = {**SAMPLE_RULES}
        updated["firewall_settings"] = {**updated["firewall_settings"], "default_policy": "deny"}
        with open(self.path, "w") as f:
            json.dump(updated, f)
        self.engine.load()
        d = self.engine.evaluate("9.9.9.9", 80)
        self.assertFalse(d.allowed)


# ── Logger Smoke Test ─────────────────────────────────────────────────────────

class TestLogger(unittest.TestCase):
    def test_logging_does_not_raise(self):
        # Just ensure calls don't throw
        log_info("unit test message")
        log_allowed("1.2.3.4", 54321, "localhost", 8000)
        log_blocked("5.6.7.8", 12345, "blocked IP")


# ── Integration: full proxy round-trip ───────────────────────────────────────

class TestProxyIntegration(unittest.TestCase):
    """
    Spins up a tiny upstream echo server, starts the SFW listener,
    connects through it, and verifies data flows end-to-end.
    """

    def _echo_server(self, host, port, ready_event):
        """A minimal TCP echo server."""
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((host, port))
        srv.listen(5)
        srv.settimeout(5)
        ready_event.set()
        try:
            conn, _ = srv.accept()
            with conn:
                data = conn.recv(1024)
                conn.sendall(data)  # echo back
        except Exception:
            pass
        finally:
            srv.close()

    def test_end_to_end(self):
        from sfw.listener import Listener

        upstream_port = 18000
        proxy_port = 18080

        ready = threading.Event()
        t_echo = threading.Thread(
            target=self._echo_server,
            args=("127.0.0.1", upstream_port, ready),
            daemon=True,
        )
        t_echo.start()
        ready.wait(timeout=3)

        # Rules that allow 127.0.0.1
        rules_data = {
            "firewall_settings": {"default_policy": "allow", "max_connections_per_ip": 10},
            "blocklist": {"ips": [], "ports": [], "keywords": []},
            "allowlist": {"ips": ["127.0.0.1"]},
        }
        path = make_rules_file(rules_data)
        engine = RulesEngine(rules_path=path)
        firewall = Listener(
            listen_host="127.0.0.1",
            listen_port=proxy_port,
            target_host="127.0.0.1",
            target_port=upstream_port,
            rules_engine=engine,
        )

        t_fw = threading.Thread(target=firewall.start, daemon=True)
        t_fw.start()
        time.sleep(0.3)  # let listener bind

        try:
            client = socket.create_connection(("127.0.0.1", proxy_port), timeout=5)
            client.sendall(b"hello sfw")
            response = client.recv(1024)
            client.close()
            self.assertEqual(response, b"hello sfw")
        finally:
            firewall.stop()
            os.unlink(path)


if __name__ == "__main__":
    unittest.main(verbosity=2)