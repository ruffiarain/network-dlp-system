#!/usr/bin/env python3
"""Sink server for the lab target VM: HTTP, HTTPS, FTP, SMTP and DNS. Standard library only.

Everything received is counted and discarded.  sudo python3 lab_server.py
"""
import argparse
import os
import socket
import socketserver
import ssl
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Http(BaseHTTPRequestHandler):
    def do_POST(self):
        size = len(self.rfile.read(min(int(self.headers.get("Content-Length", 0)), 10_000_000)))
        print(f"HTTP received {size} bytes on {self.path}", flush=True)
        self.send_response(200)
        self.send_header("Content-Length", "3")
        self.end_headers()
        self.wfile.write(b"OK\n")


class Smtp(socketserver.StreamRequestHandler):
    def handle(self):
        self.wfile.write(b"220 lab SMTP\r\n")
        in_data, size = False, 0
        for line in self.rfile:
            if in_data:
                if line.rstrip(b"\r\n") == b".":
                    in_data = False
                    print(f"SMTP received {size} bytes", flush=True)
                    self.wfile.write(b"250 queued\r\n")
                else:
                    size += len(line)
                continue
            verb = line[:4].upper()
            if verb == b"DATA":
                in_data = True
                self.wfile.write(b"354 end with .\r\n")
            elif verb == b"QUIT":
                self.wfile.write(b"221 bye\r\n")
                return
            else:
                self.wfile.write(b"250 ok\r\n")


class Ftp(socketserver.StreamRequestHandler):
    """Just enough FTP for passive-mode uploads. Accepts any login and stores nothing."""

    def reply(self, text):
        self.wfile.write(text.encode() + b"\r\n")

    def handle(self):
        self.reply("220 lab FTP")
        listener = None
        for line in self.rfile:
            verb = line.decode("latin-1").strip().split(" ")[0].upper()
            if verb == "USER":
                self.reply("331 password please")
            elif verb == "PASS":
                self.reply("230 logged in")
            elif verb == "TYPE":
                self.reply("200 ok")
            elif verb == "PASV":
                host = self.connection.getsockname()[0]
                listener = socket.create_server((host, 0))
                listener.settimeout(10)
                port = listener.getsockname()[1]
                self.reply(f"227 Entering Passive Mode ({host.replace('.', ',')},{port >> 8},{port & 255})")
            elif verb == "STOR" and listener:
                self.reply("150 send data")
                size = 0
                try:
                    data, _ = listener.accept()
                    with data:
                        data.settimeout(10)
                        while chunk := data.recv(65536):
                            size += len(chunk)
                    print(f"FTP received {size} bytes", flush=True)
                    self.reply("226 done")
                except OSError:
                    self.reply("426 transfer aborted")
                listener.close()
                listener = None
            elif verb == "QUIT":
                self.reply("221 bye")
                return
            else:
                self.reply("502 not implemented")


class Dns(socketserver.BaseRequestHandler):
    def handle(self):
        query, sock = self.request
        if len(query) >= 12:  # answer NXDOMAIN
            sock.sendto(query[:2] + b"\x81\x83" + query[4:6] + b"\0" * 6 + query[12:], self.client_address)


class TcpServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def handle_error(self, request, client_address):
        print(f"Connection from {client_address[0]} was reset or failed (transfer stopped)", flush=True)


def self_signed_context():
    with tempfile.TemporaryDirectory() as folder:
        cert, key = os.path.join(folder, "c.pem"), os.path.join(folder, "k.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "7",
                        "-subj", "/CN=lab.server", "-keyout", key, "-out", cert],
                       check=True, capture_output=True)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        return context


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--bind", default="0.0.0.0")
    parser.add_argument("--http", type=int, default=80)
    parser.add_argument("--https", type=int, default=443, help="0 disables HTTPS")
    parser.add_argument("--ftp", type=int, default=21)
    parser.add_argument("--smtp", type=int, default=25)
    parser.add_argument("--dns", type=int, default=53)
    args = parser.parse_args()
    servers = [ThreadingHTTPServer((args.bind, args.http), Http),
               TcpServer((args.bind, args.ftp), Ftp), TcpServer((args.bind, args.smtp), Smtp),
               socketserver.ThreadingUDPServer((args.bind, args.dns), Dns)]
    if args.https:
        secure = ThreadingHTTPServer((args.bind, args.https), Http)
        secure.socket = self_signed_context().wrap_socket(secure.socket, server_side=True)
        servers.append(secure)
    for server in servers:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    print("Lab server ready. Ctrl+C to stop.", flush=True)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
