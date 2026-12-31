#!/usr/bin/env python3
"""Send SYNTHETIC test traffic from the client VM. Standard library only.

    python3 traffic_generator.py --server 192.168.60.10
"""
import argparse
import base64
import ftplib
import hashlib
import io
import json
import random
import smtplib
import socket
import ssl
import time
import urllib.error
import urllib.request
import uuid
from email.message import EmailMessage

# All values are invented. The card numbers are published payment-industry test numbers.
CNIC = "35202-1234567-1"
CARD = "4111 1111 1111 1111"
API_KEY = "sk_" + "test_" + "FAKEFAKEFAKE1234567890ab"
PASSWORD = "FakeP@ss123"


def http_post(url, body, content_type, context=None):
    request = urllib.request.Request(url, data=body, headers={"Content-Type": content_type})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                         urllib.request.HTTPSHandler(context=context))
    try:
        with opener.open(request, timeout=8) as response:
            return f"delivered ({response.status})"
    except urllib.error.HTTPError as error:
        return "BLOCKED (403)" if error.code == 403 else f"HTTP {error.code}"


def multipart(filename, content):
    boundary = uuid.uuid4().hex
    body = (f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{filename}"\r\n'
            f"Content-Type: text/plain\r\n\r\n{content}\r\n--{boundary}--\r\n").encode()
    return body, f"multipart/form-data; boundary={boundary}"


def send_ftp(server, port, content):
    ftp = ftplib.FTP()
    ftp.connect(server, port, timeout=8)
    ftp.login("labuser", "labpass123")
    time.sleep(0.3)
    ftp.storbinary("STOR synthetic_export.csv", io.BytesIO(content.encode()))
    ftp.quit()
    return "upload finished (check the dashboard)"


def send_smtp(server, port):
    message = EmailMessage()
    message["From"], message["To"] = "student@lab.local", "outside@example.net"
    message["Subject"] = "Synthetic DLP test"
    message.set_content("Attached is fake data for the lab.")
    message.add_attachment(f"name,card\nTest User,{CARD}\n".encode(),
                           maintype="application", subtype="octet-stream", filename="cards.csv")
    with smtplib.SMTP(server, port, local_hostname="client.lab.local", timeout=8) as smtp:
        smtp.send_message(message)
    return "message sent (check the dashboard)"


def send_smtp_streamed(server, port):
    """Pause in the middle of DATA, like a large upload, so the gateway has time to reset it."""
    with smtplib.SMTP(server, port, local_hostname="client.lab.local", timeout=8) as smtp:
        smtp.ehlo()
        smtp.mail("student@lab.local")
        smtp.rcpt("outside@example.net")
        smtp.docmd("DATA")
        smtp.send(f"Subject: streamed test\r\n\r\ncnic={CNIC}\r\n")
        time.sleep(1.5)
        smtp.send("rest of the file\r\n.\r\n")
        code, _ = smtp.getreply()
    return f"NOT stopped, server replied {code}"


def send_dns(server, port, name):
    wire = b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\0"
    query = random.randbytes(2) + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + wire + b"\x00\x01\x00\x01"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(2)
        sock.sendto(query, (server, port))
        try:
            sock.recv(512)
            return "answered"
        except OSError:
            return "no answer (dropped, or no DNS server)"


def tunnel_name(label_length):
    encoded = "".join(base64.b32encode(hashlib.sha256(f"fake-{i}".encode()).digest()).decode()
                      for i in range(3)).replace("=", "").lower()
    return f"{encoded[:label_length]}.exfil.lab"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--server", default="192.168.60.10")
    parser.add_argument("--http-port", type=int, default=80)
    parser.add_argument("--https", action="store_true", help="also test HTTPS through the proxy")
    parser.add_argument("--cafile", help="mitmproxy-ca-cert.pem copied from the gateway")
    parser.add_argument("--ftp-port", type=int, default=21)
    parser.add_argument("--smtp-port", type=int, default=25)
    parser.add_argument("--dns-port", type=int, default=53)
    parser.add_argument("--only", choices=["http", "ftp", "smtp", "dns", "stream"])
    args = parser.parse_args()
    base = f"http://{args.server}:{args.http_port}"
    form = "application/x-www-form-urlencoded"
    tests = [
        ("http", "HTTP clean POST", lambda: http_post(base + "/notes", b"msg=hello+world", form)),
        ("http", "HTTP fake CNIC", lambda: http_post(base + "/form", f"cnic={CNIC}".encode(), form)),
        ("http", "HTTP fake password", lambda: http_post(
            base + "/login", f"username=test&password={PASSWORD}".encode(), form)),
        ("http", "HTTP fake API key (JSON)", lambda: http_post(
            base + "/api", json.dumps({"api_key": API_KEY}).encode(), "application/json")),
        ("http", "HTTP multipart fake card", lambda: http_post(
            base + "/upload", *multipart("cards.txt", f"card: {CARD}"))),
        ("ftp", "FTP fake records", lambda: send_ftp(
            args.server, args.ftp_port, f"name,cnic\nTest User,{CNIC}\n")),
        ("smtp", "SMTP base64 attachment", lambda: send_smtp(args.server, args.smtp_port)),
        ("stream", "SMTP streamed (RST demo)", lambda: send_smtp_streamed(args.server, args.smtp_port)),
        ("dns", "DNS normal query", lambda: send_dns(args.server, args.dns_port, "www.example.com")),
        ("dns", "DNS high entropy (alert)", lambda: send_dns(args.server, args.dns_port, tunnel_name(32))),
        ("dns", "DNS long and random (block)", lambda: send_dns(args.server, args.dns_port, tunnel_name(60))),
    ]
    if args.https:
        context = ssl.create_default_context(cafile=args.cafile)
        tests.append(("http", "HTTPS fake CNIC", lambda: http_post(
            f"https://{args.server}/form", f"cnic={CNIC}".encode(), form, context)))
    for group, label, action in tests:
        if (args.only and group != args.only) or (group == "stream" and args.only != "stream"):
            continue
        try:
            outcome = action()
        except Exception as error:  # a reset connection is an expected result here
            outcome = f"connection stopped: {type(error).__name__}: {error}"
        print(f"{label:32} {outcome}", flush=True)
        time.sleep(0.5)


if __name__ == "__main__":
    main()
