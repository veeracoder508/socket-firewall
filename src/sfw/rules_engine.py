"""
SFW Module 2: Rules Engine (The Brain)
----------------------------------------
Loads rules.json and evaluates every incoming connection against:
  1. Allowlist IPs  → always PASS (whitelist takes priority)
  2. Blocklist IPs  → DENY (supports exact IP and CIDR /24 ranges)
  3. Blocklist ports → DENY
  4. Default policy  → 'allow' or 'deny'

Uses sets and ipaddress for O(1) / fast lookups to minimise latency.
"""

import ipaddress
import json
import os
from dataclasses import dataclass
from typing import List, Set


DEFAULT_RULES_PATH = os.path.join(
    os.path.dirname(os.path.dirname(__file__)), "rules.json"
)


@dataclass
class Decision:
    allowed: bool
    reason: str  # human-readable explanation logged by the Logger


class RulesEngine:
    def __init__(self, rules_path: str = DEFAULT_RULES_PATH) -> None:
        self.rules_path = rules_path
        self._allowlist_ips: Set[str] = set()
        self._blocklist_ips: Set[str] = set()
        self._blocklist_networks: List[ipaddress.IPv4Network] = []
        self._blocklist_ports: Set[int] = set()
        self._keywords: List[str] = []
        self._default_policy: str = "allow"
        self._max_conn_per_ip: int = 50
        self.load()

    # ── Loading ───────────────────────────────────────────────────────────────

    def load(self) -> None:
        """(Re-)load rules from disk. Call this to hot-reload without restart."""
        with open(self.rules_path, "r", encoding="utf-8") as f:
            cfg = json.load(f)

        settings = cfg.get("firewall_settings", {})
        self._default_policy = settings.get("default_policy", "allow").lower()
        self._max_conn_per_ip = settings.get("max_connections_per_ip", 50)

        bl = cfg.get("blocklist", {})
        self._blocklist_ports = set(bl.get("ports", []))
        self._keywords = [kw.lower() for kw in bl.get("keywords", [])]

        # Separate plain IPs from CIDR ranges
        self._blocklist_ips = set()
        self._blocklist_networks = []
        for entry in bl.get("ips", []):
            if "/" in entry:
                self._blocklist_networks.append(
                    ipaddress.ip_network(entry, strict=False)
                )
            else:
                self._blocklist_ips.add(entry)

        al = cfg.get("allowlist", {})
        self._allowlist_ips = set(al.get("ips", []))

    # ── Connection evaluation ─────────────────────────────────────────────────

    def evaluate(self, client_ip: str, target_port: int) -> Decision:
        """
        Returns a Decision for an incoming connection attempt.

        Parameters
        ----------
        client_ip   : source IP of the connecting client
        target_port : port the client wants to reach on the upstream server
        """

        # 1. Allowlist always wins
        if client_ip in self._allowlist_ips:
            return Decision(allowed=True, reason="allowlist")

        # 2. Blocked IP (exact)
        if client_ip in self._blocklist_ips:
            return Decision(allowed=False, reason=f"blocked IP {client_ip}")

        # 3. Blocked CIDR range
        try:
            addr = ipaddress.ip_address(client_ip)
            for net in self._blocklist_networks:
                if addr in net:
                    return Decision(
                        allowed=False, reason=f"blocked network {net}"
                    )
        except ValueError:
            pass  # malformed IP — let default policy decide

        # 4. Blocked port
        if target_port in self._blocklist_ports:
            return Decision(
                allowed=False, reason=f"blocked port {target_port}"
            )

        # 5. Default policy
        if self._default_policy == "allow":
            return Decision(allowed=True, reason="default allow")
        return Decision(allowed=False, reason="default deny")

    # ── Content / DPI helpers ─────────────────────────────────────────────────

    def inspect_payload(self, data: bytes) -> str | None:
        """
        Deep Packet Inspection: scan raw bytes for banned keywords.
        Returns the matched keyword string, or None if clean.
        """
        try:
            text = data.decode("utf-8", errors="ignore").lower()
        except Exception:
            return None
        for kw in self._keywords:
            if kw in text:
                return kw
        return None

    # ── Accessors ─────────────────────────────────────────────────────────────

    @property
    def max_connections_per_ip(self) -> int:
        return self._max_conn_per_ip