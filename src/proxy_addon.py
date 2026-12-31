"""mitmproxy addon: inline HTTP/HTTPS inspection and blocking.

Run from the project root:  mitmdump --mode transparent --showhost -s src/proxy_addon.py
"""
from __future__ import annotations

import logging
import sys
from pathlib import Path
from urllib.parse import unquote_plus

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from mitmproxy import http  # noqa: E402

from src import detector, parsers  # noqa: E402
from src.pipeline import Meta, Pipeline  # noqa: E402
from src.policy import Policy  # noqa: E402
from src.storage import Storage  # noqa: E402

log = logging.getLogger("dlp.proxy")
# Normal authentication headers are not treated as leaks.
SKIPPED_HEADERS = {"authorization", "proxy-authorization", "cookie", "host", "content-length"}
BLOCK_PAGE = b"<h1>403 Blocked by DLP gateway</h1><p>This request contained restricted data.</p>"


def _body(message) -> bytes:
    try:
        return message.content or b""
    except ValueError:  # broken Content-Encoding
        return message.raw_content or b""


class DlpAddon:
    def __init__(self, pipeline: Pipeline | None = None):
        self.pipeline = pipeline or Pipeline(Policy.load(), Storage())
        self.max_body = int(self.pipeline.policy.section("proxy").get("max_body_bytes", 5242880))

    def _meta(self, flow: http.HTTPFlow) -> Meta:
        address = flow.server_conn.address or (flow.request.host, flow.request.port)
        peer = flow.server_conn.peername
        return Meta(
            src_ip=flow.client_conn.peername[0],
            dst_ip=peer[0] if peer else address[0],
            dst_port=address[1],
            dst_host=flow.request.pretty_host,
            protocol=flow.request.scheme.upper(),
            detail=f"{flow.request.method} {flow.request.path.split('?')[0][:200]}",
        )

    def _block(self, flow: http.HTTPFlow) -> None:
        flow.response = http.Response.make(403, BLOCK_PAGE, {"Content-Type": "text/html",
                                                             "Connection": "close"})

    def request(self, flow: http.HTTPFlow) -> None:
        try:
            meta = self._meta(flow)
            body = _body(flow.request)
            texts = [unquote_plus(flow.request.path)]
            texts += [f"{k}: {v}" for k, v in flow.request.headers.items()
                      if k.lower() not in SKIPPED_HEADERS]
            texts += parsers.extract_http_body_texts(
                flow.request.headers.get("content-type", ""), body[:self.max_body])
            findings = self.pipeline.scan(texts)
            if len(body) > self.max_body:
                findings.append(detector.Finding("oversize", str(len(body)), f"{len(body)} bytes",
                                                 0, 0, "body exceeds the inspection limit"))
            if findings and self.pipeline.record(findings, meta) == "block":
                self._block(flow)
        except Exception:
            log.exception("inspection failed; blocking the request (fail closed)")
            self._block(flow)

    def websocket_message(self, flow: http.HTTPFlow) -> None:
        message = flow.websocket.messages[-1]
        if not message.from_client:
            return
        try:
            findings = self.pipeline.scan([parsers.decode_text(message.content[:self.max_body])])
            if findings and self.pipeline.record(findings, self._meta(flow)) == "block":
                message.drop()
        except Exception:
            log.exception("websocket inspection failed; dropping the message")
            message.drop()


def load(loader):
    """Created at load time, so importing this module for tests touches no database."""
    from mitmproxy import ctx
    ctx.master.addons.add(DlpAddon())
