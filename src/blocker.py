"""Active response: forged TCP RST packets and temporary iptables rules.

Every function honours dry_run, which is the default: nothing is sent or changed.
"""
from __future__ import annotations

import argparse
import ipaddress
import logging
import subprocess
import threading

log = logging.getLogger("dlp.blocker")
CHAIN = "DLP_BLOCK"


def send_tcp_reset(src_ip: str, src_port: int, dst_ip: str, dst_port: int,
                   seq: int, ack: int, dry_run: bool = True) -> None:
    """Reset both ends of a connection. seq/ack are the client's next seq and ack numbers."""
    if dry_run:
        log.info("[dry-run] TCP RST %s:%s <-> %s:%s", src_ip, src_port, dst_ip, dst_port)
        return
    from scapy.all import IP, TCP, conf, send
    from scapy.supersocket import L3RawSocket

    # A raw IP socket goes through netfilter, so NAT is applied to the spoofed reset.
    previous, conf.L3socket = conf.L3socket, L3RawSocket
    try:
        packets = [IP(src=src_ip, dst=dst_ip) / TCP(sport=src_port, dport=dst_port, flags="R",
                                                    seq=seq % 2 ** 32)]
        packets.append(IP(src=dst_ip, dst=src_ip) / TCP(sport=dst_port, dport=src_port,
                                                        flags="R", seq=ack % 2 ** 32))
        send(packets, verbose=False)
    finally:
        conf.L3socket = previous


class IptablesBlocker:
    """Temporary DROP/REJECT rules in a dedicated chain hooked into FORWARD."""

    def __init__(self, dry_run: bool = True, seconds: int = 60):
        self.dry_run = dry_run
        self.seconds = seconds
        self.commands: list[list[str]] = []  # history, useful for demos and tests
        self._active: set[tuple[str, ...]] = set()
        self._lock = threading.Lock()

    def _run(self, *args: str, check: bool = True) -> bool:
        command = ["iptables", "-w", *args]
        self.commands.append(command)
        if self.dry_run:
            log.info("[dry-run] %s", " ".join(command))
            return True
        try:
            result = subprocess.run(command, capture_output=True, text=True, timeout=10)
        except (OSError, subprocess.TimeoutExpired) as error:
            log.error("iptables failed: %s", error)
            return False
        if result.returncode and check:
            log.error("iptables failed: %s", result.stderr.strip())
        return result.returncode == 0

    def setup(self) -> None:
        self._run("-N", CHAIN, check=False)
        if self.dry_run or not self._run("-C", "FORWARD", "-j", CHAIN, check=False):
            self._run("-I", "FORWARD", "1", "-j", CHAIN)

    def flush(self) -> None:
        self._run("-F", CHAIN, check=False)
        with self._lock:
            self._active.clear()

    def _add(self, rule: tuple[str, ...]) -> None:
        with self._lock:
            if rule in self._active:
                return
            self._active.add(rule)
        if not self._run("-A", CHAIN, *rule):
            with self._lock:
                self._active.discard(rule)
            return
        timer = threading.Timer(self.seconds, self._remove, args=(rule,))
        timer.daemon = True
        timer.start()

    def _remove(self, rule: tuple[str, ...]) -> None:
        self._run("-D", CHAIN, *rule, check=False)
        with self._lock:
            self._active.discard(rule)

    def block_destination(self, src_ip: str, dst_ip: str, dst_port: int) -> None:
        ipaddress.ip_address(src_ip), ipaddress.ip_address(dst_ip)  # reject non-addresses
        self._add(("-s", src_ip, "-d", dst_ip, "-p", "tcp", "--dport", str(int(dst_port)),
                   "-j", "REJECT", "--reject-with", "tcp-reset"))

    def block_dns_domain(self, src_ip: str, domain: str) -> None:
        """Drop further queries for one parent domain, leaving other DNS traffic alone."""
        ipaddress.ip_address(src_ip)
        wire = ""
        for label in domain.rstrip(".").split("."):
            raw = label.encode("latin-1", "replace")[:63]
            wire += f"|{len(raw):02x}{raw.hex()}|"
        self._add(("-s", src_ip, "-p", "udp", "--dport", "53", "-m", "string", "--algo", "bm",
                   "--icase", "--hex-string", wire, "-j", "DROP"))


def main() -> None:
    parser = argparse.ArgumentParser(description="Manage DLP block rules (run with sudo)")
    parser.add_argument("command", choices=["list", "flush"])
    args = parser.parse_args()
    flag = "-S" if args.command == "list" else "-F"
    raise SystemExit(subprocess.run(["iptables", flag, CHAIN]).returncode)


if __name__ == "__main__":
    main()
