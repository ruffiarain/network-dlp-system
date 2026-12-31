"""Policy loading and allow / alert / block decisions."""
from __future__ import annotations

import ipaddress
import json
import os
import socket
import time
from dataclasses import dataclass
from pathlib import Path

from .detector import Finding

DEFAULT_PATH = Path(__file__).resolve().parent.parent / "config" / "policy.json"
ACTIONS = ("allow", "alert", "block")
RISKS = ("low", "medium", "high")


@dataclass(frozen=True)
class Decision:
    action: str
    risk: str
    reason: str


def _resolve(host: str) -> set[str]:
    try:
        return {info[4][0] for info in socket.getaddrinfo(host, None)}
    except (OSError, UnicodeError):
        return set()


class Policy:
    def __init__(self, data: dict, resolver=_resolve):
        self.data = data
        self._resolver = resolver
        self._cache: dict[str, tuple[float, set[str]]] = {}
        self._validate()
        self.internal = [ipaddress.ip_network(n) for n in data.get("internal_networks", [])]
        self.networks, self.domains = [], []
        for entry in data.get("trusted_destinations", []):
            try:
                self.networks.append(ipaddress.ip_network(entry, strict=False))
            except ValueError:
                self.domains.append(entry.lower().rstrip("."))

    @classmethod
    def load(cls, path: str | os.PathLike | None = None) -> "Policy":
        path = path or os.environ.get("DLP_POLICY") or DEFAULT_PATH
        with open(path, encoding="utf-8") as handle:
            return cls(json.load(handle))

    def _validate(self) -> None:
        if self.data.get("default_action", "allow") not in ACTIONS:
            raise ValueError("default_action must be allow, alert or block")
        for name, rule in self.data.get("rules", {}).items():
            for part in (rule, rule.get("high_confidence")):
                if part and (part.get("action") not in ACTIONS or part.get("risk") not in RISKS):
                    raise ValueError(f"rule {name}: invalid risk or action")

    def section(self, name: str) -> dict:
        return self.data.get(name, {})

    def is_internal(self, ip: str) -> bool:
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(address in network for network in self.internal)

    def _domain_matches(self, host: str) -> bool:
        for pattern in self.domains:
            if pattern.startswith("*."):
                if host.endswith(pattern[1:]):
                    return True
            elif host == pattern:
                return True
        return False

    def is_trusted(self, ip: str = "", host: str = "", verify_host: bool = True) -> bool:
        """IP/CIDR entries match the real destination address.

        A domain entry is honoured for a connection only if that name resolves to the
        destination IP, because a client can put any value in a Host header or SNI.
        verify_host=False is for DNS queries, where the name itself is the destination.
        """
        try:
            address = ipaddress.ip_address(ip) if ip else None
        except ValueError:
            address = None
        if verify_host and address and any(address in n for n in self.networks):
            return True
        host = (host or "").lower().rstrip(".")
        if not host or not self._domain_matches(host):
            return False
        if not verify_host:
            return True
        expires, addresses = self._cache.get(host, (0.0, set()))
        if time.monotonic() > expires:
            addresses = self._resolver(host)
            self._cache[host] = (time.monotonic() + 60, addresses)
        return ip in addresses

    def evaluate(self, finding: Finding, dst_ip: str = "", dst_host: str = "",
                 is_dns: bool = False) -> Decision:
        rule = self.data.get("rules", {}).get(finding.data_type)
        if rule is None:
            return Decision(self.data.get("default_action", "allow"), "low", "no rule")
        if not rule.get("enabled", True):
            return Decision("allow", rule["risk"], "rule disabled")
        chosen = rule.get("high_confidence", rule) if finding.high_confidence else rule
        if self.is_trusted(dst_ip, dst_host, verify_host=not is_dns):
            return Decision("allow", chosen["risk"], "trusted destination")
        return Decision(chosen["action"], chosen["risk"], f"rule {finding.data_type}")


def strongest(decisions: list[Decision]) -> str:
    return max((d.action for d in decisions), key=ACTIONS.index, default="allow")
