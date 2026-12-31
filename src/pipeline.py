"""Shared detect -> decide -> record path used by both the sniffer and the proxy."""
from __future__ import annotations

import logging
from dataclasses import dataclass

from . import detector
from .policy import Decision, Policy, strongest
from .storage import Storage

log = logging.getLogger("dlp")


@dataclass
class Meta:
    src_ip: str
    dst_ip: str
    dst_port: int
    protocol: str
    dst_host: str = ""
    detail: str = ""


class Pipeline:
    def __init__(self, policy: Policy, storage: Storage):
        self.policy = policy
        self.storage = storage

    def scan(self, texts: list[str]) -> list[detector.Finding]:
        found: dict[tuple[str, str], detector.Finding] = {}
        for text in texts:
            for finding in detector.scan_text(text):
                found.setdefault((finding.data_type, finding.value), finding)
        return list(found.values())

    def record(self, findings: list[detector.Finding], meta: Meta) -> str:
        """Store one event per finding and return the strongest action."""
        decisions: list[Decision] = []
        for finding in findings:
            is_dns = finding.data_type == "dns_tunnel"
            decision = self.policy.evaluate(finding, meta.dst_ip, meta.dst_host, is_dns=is_dns)
            decisions.append(decision)
            host = detector.parent_domain(finding.value) if is_dns else meta.dst_host
            self.storage.add_event(
                src_ip=meta.src_ip, dst_ip=meta.dst_ip, dst_port=meta.dst_port,
                dst_host=host, protocol=meta.protocol, data_type=finding.data_type,
                risk=decision.risk, action=decision.action, masked_value=finding.masked,
                detail=detector.redact(f"{meta.detail} [{decision.reason}]".strip()),
                evidence=f"value={finding.value}\ncontext={finding.context}")
            log.warning("%s %s %s -> %s:%s %s (%s)", decision.action.upper(), meta.protocol,
                        meta.src_ip, meta.dst_ip, meta.dst_port, finding.data_type,
                        finding.masked)
        return strongest(decisions)
