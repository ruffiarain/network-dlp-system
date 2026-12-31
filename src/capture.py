"""Passive Scapy sniffer for FTP, SMTP, DNS and cleartext HTTP on non-proxied ports.

Run with root:  sudo .venv/bin/python -m src.capture --iface ens33 [--enforce]
"""
from __future__ import annotations

import argparse
import logging
import signal
import time
from dataclasses import dataclass, field

from . import detector, parsers
from .blocker import IptablesBlocker, send_tcp_reset
from .pipeline import Meta, Pipeline
from .policy import Policy
from .storage import Storage

log = logging.getLogger("dlp.capture")
MOD = 2 ** 32
MAX_PENDING = 256


class TcpStream:
    """One direction (client to server) of a TCP connection, reassembled by sequence number."""

    def __init__(self, first_seq: int, limit: int):
        self.base = first_seq
        self.limit = limit
        self.data = bytearray()
        self.pending: dict[int, bytes] = {}

    def add(self, seq: int, payload: bytes) -> bool:
        """Insert a segment; return True when new contiguous bytes became available."""
        offset = (seq - self.base) % MOD
        if offset >= MOD // 2:  # begins before our base: keep only the newer part
            payload, offset = payload[MOD - offset:], 0
        if not payload or offset >= self.limit:
            return False
        if offset > len(self.data):
            if len(self.pending) < MAX_PENDING:
                self.pending[offset] = payload[:self.limit - offset]
            return False
        before = len(self.data)
        self._append(offset, payload)
        for start in sorted(self.pending):
            if start > len(self.data):
                break
            self._append(start, self.pending.pop(start))
        return len(self.data) > before

    def _append(self, offset: int, payload: bytes) -> None:
        overlap = len(self.data) - offset  # retransmitted bytes: first copy wins
        self.data += payload[overlap:self.limit - offset]


@dataclass
class Flow:
    stream: TcpStream
    kind: str
    last_seen: float
    reported: set = field(default_factory=set)
    scanned: int = 0


class CaptureEngine:
    def __init__(self, pipeline: Pipeline, ports: list[int] | None = None,
                 enforce: bool = False, blocker: IptablesBlocker | None = None):
        config = pipeline.policy.section("capture")
        enforcement = pipeline.policy.section("enforcement")
        self.pipeline = pipeline
        self.ports = set(ports or config.get("ports", [21, 25, 8000]))
        self.dns_port = int(config.get("dns_port", 53))
        self.max_stream = int(config.get("max_stream_bytes", 2 * 1024 * 1024))
        self.max_flows = int(config.get("max_flows", 2000))
        self.idle = int(config.get("idle_timeout_seconds", 120))
        self.enforce = enforce
        self.use_reset = enforcement.get("tcp_reset", True)
        self.use_iptables = enforcement.get("iptables_block", True)
        self.blocker = blocker or IptablesBlocker(
            dry_run=not enforce, seconds=int(enforcement.get("block_seconds", 60)))
        self.flows: dict[tuple, Flow] = {}
        self.ftp_data: dict[tuple[str, int], float] = {}
        self.dns_seen: dict[tuple, float] = {}
        self._last_sweep = time.monotonic()

    # ---- packet entry point
    def handle_packet(self, packet) -> None:
        try:
            self._dispatch(packet)
        except Exception:
            log.exception("packet processing error")

    def _dispatch(self, packet) -> None:
        from scapy.all import IP, TCP, UDP
        if IP not in packet:
            return
        ip = packet[IP]
        if ip.frag or ip.flags.MF:
            return  # fragments are not reassembled (documented limitation)
        now = time.monotonic()
        if now - self._last_sweep > 10:
            self._sweep(now)
        if UDP in packet:
            udp = packet[UDP]
            if udp.dport == self.dns_port and self.pipeline.policy.is_internal(ip.src):
                self.handle_dns(ip.src, ip.dst, bytes(udp.payload)[:max(0, udp.len - 8)])
        elif TCP in packet:
            tcp = packet[TCP]
            # ip.len excludes Ethernet padding, which must not enter the stream.
            length = max(0, ip.len - ip.ihl * 4 - tcp.dataofs * 4)
            self.handle_tcp(ip.src, tcp.sport, ip.dst, tcp.dport, tcp.seq, tcp.ack,
                            int(tcp.flags), bytes(tcp.payload)[:length], now)

    # ---- DNS
    def handle_dns(self, src: str, dst: str, payload: bytes) -> None:
        thresholds = self.pipeline.policy.section("dns_thresholds")
        for qname, _qtype in parsers.parse_dns_queries(payload):
            finding = detector.detect_dns_tunnel(qname, thresholds)
            if not finding:
                continue
            key = (src, qname.lower())
            if time.monotonic() - self.dns_seen.get(key, -1e9) < 30:
                continue  # A and AAAA lookups or retries of the same name
            self.dns_seen[key] = time.monotonic()
            meta = Meta(src, dst, self.dns_port, "DNS", detail="DNS query")
            if self.pipeline.record([finding], meta) == "block" and self.use_iptables:
                self.blocker.block_dns_domain(src, detector.parent_domain(qname))

    # ---- TCP
    def _kind(self, src: str, sport: int, dst: str, dport: int) -> str | None:
        if (dst, dport) in self.ftp_data or (src, sport) in self.ftp_data:
            return "FTP-DATA"
        if dport not in self.ports:
            return None
        if dport == 21:
            return "FTP"
        if dport in (25, 587, 2525):
            return "SMTP"
        return "HTTP"

    def _learn_ftp(self, payload: bytes, server_ip: str | None) -> None:
        for line in parsers.decode_text(payload).splitlines():
            endpoint = parsers.parse_ftp_data_endpoint(line)
            if endpoint:
                host, port = endpoint
                self.ftp_data[(host or server_ip or "", port)] = time.monotonic()

    def handle_tcp(self, src, sport, dst, dport, seq, ack, flags, payload, now) -> None:
        fin, syn, rst = flags & 0x01, flags & 0x02, flags & 0x04
        if not self.pipeline.policy.is_internal(src):
            if sport == 21 and payload:  # server replies carry passive-mode ports
                self._learn_ftp(payload, src)
            return
        key = (src, sport, dst, dport)
        flow = self.flows.get(key)
        if syn:
            flow = None
            self.flows.pop(key, None)
        if flow is None:
            kind = self._kind(src, sport, dst, dport)
            if kind is None or rst or not (syn or payload):
                return
            if len(self.flows) >= self.max_flows:
                self.flows.pop(min(self.flows, key=lambda k: self.flows[k].last_seen))
            first = (seq + 1) % MOD if syn else seq
            flow = self.flows[key] = Flow(TcpStream(first, self.max_stream), kind, now)
        flow.last_seen = now
        changed = bool(payload) and flow.stream.add((seq + 1) % MOD if syn else seq, payload)
        if changed and flow.kind == "FTP":
            self._learn_ftp(payload, None)
        final = bool(fin or rst)
        if changed or final:
            next_seq = (seq + len(payload) + (1 if fin else 0)) % MOD
            self.inspect(key, flow, final, next_seq, ack)
        if final:
            self.flows.pop(key, None)

    def _texts(self, flow: Flow, final: bool) -> tuple[list[str], str]:
        data = bytes(flow.stream.data)
        if flow.kind == "HTTP":
            requests = parsers.parse_http_requests(data)
            texts = [t for r in requests if r.complete or final for t in r.texts]
            detail = f"{requests[0].method} {requests[0].target.split('?')[0][:200]}" if requests else ""
            if not requests and final:
                texts = [parsers.decode_text(data)]
            return texts, detail
        ready = parsers.complete_lines(data, final)
        if flow.kind == "SMTP":
            return parsers.extract_smtp_texts(ready), "mail content"
        if flow.kind == "FTP":
            commands = parsers.parse_ftp_commands(ready)
            names = [a for v, a in commands if v in ("STOR", "APPE")]
            texts = [f"{v} {a}" for v, a in commands if v not in ("USER", "PASS", "PORT", "EPRT")]
            return texts, ("upload " + names[-1][:200]) if names else "control channel"
        return [parsers.decode_text(ready)], "file transfer"

    def inspect(self, key, flow: Flow, final: bool, next_seq: int, ack: int) -> None:
        # Rescanning a large stream on every segment is quadratic, so throttle it.
        size = len(flow.stream.data)
        if not final and size > 65536 and size - flow.scanned < 32768:
            return
        flow.scanned = size
        texts, detail = self._texts(flow, final)
        fresh = [f for f in self.pipeline.scan(texts)
                 if (f.data_type, f.value) not in flow.reported]
        if not fresh:
            return
        flow.reported.update((f.data_type, f.value) for f in fresh)
        src, sport, dst, dport = key
        meta = Meta(src, dst, dport, flow.kind, detail=detail)
        if self.pipeline.record(fresh, meta) != "block":
            return
        if self.use_reset:
            send_tcp_reset(src, sport, dst, dport, next_seq, ack, dry_run=not self.enforce)
        if self.use_iptables:
            self.blocker.block_destination(src, dst, dport)

    def _sweep(self, now: float) -> None:
        self._last_sweep = now
        for key in [k for k, f in self.flows.items() if now - f.last_seen > self.idle]:
            flow = self.flows.pop(key)
            self.inspect(key, flow, True, 0, 0)
        self.ftp_data = {k: t for k, t in self.ftp_data.items() if now - t < self.idle}
        self.dns_seen = {k: t for k, t in self.dns_seen.items() if now - t < 30}


def main() -> None:
    parser = argparse.ArgumentParser(description="DLP network sniffer")
    parser.add_argument("--iface", default="ens33", help="internal (client-facing) interface")
    parser.add_argument("--ports", help="comma-separated TCP ports (overrides policy.json)")
    parser.add_argument("--enforce", action="store_true",
                        help="send TCP resets and change iptables (default: dry run)")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

    from scapy.all import sniff
    pipeline = Pipeline(Policy.load(), Storage())
    ports = [int(p) for p in args.ports.split(",")] if args.ports else None
    engine = CaptureEngine(pipeline, ports=ports, enforce=args.enforce)
    if engine.use_iptables:
        engine.blocker.setup()
    # Ctrl+C and "kill" both stop cleanly, so temporary iptables rules are removed.
    signal.signal(signal.SIGINT, signal.default_int_handler)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    log.info("sniffing on %s, mode=%s", args.iface, "ENFORCE" if args.enforce else "dry-run")
    try:
        sniff(iface=args.iface, filter=f"ip and (tcp or udp port {engine.dns_port})",
              prn=engine.handle_packet, store=False)
    finally:
        if engine.use_iptables:
            engine.blocker.flush()


if __name__ == "__main__":
    main()
