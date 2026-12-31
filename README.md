# Network-Based Data Loss Prevention (DLP) System
**VMware setup (Kali, Ubuntu, Windows Server):** see [SETUP_GUIDE.md](SETUP_GUIDE.md).
 Network Security project, Iqra University. Use **synthetic data only**, inside an isolated lab.

## 1. Design

```
Client 192.168.50.10          DLP gateway (Ubuntu)                 Lab server 192.168.60.10
   VMnet2  ───────────►  ens33 192.168.50.1 | ens34 192.168.60.1  ───────────►  VMnet3
                           ├─ 80/443 → mitmproxy  (inline: returns 403)
                           ├─ FTP, SMTP, DNS, 8000 → Scapy sniffer (TCP RST + iptables)
                           └─ detector → policy → encrypted, hash-chained SQLite → Flask dashboard
```

| Path | How it enforces | What to claim in your report |
|---|---|---|
| HTTP/HTTPS | Proxy holds the request until it is inspected | Prevention |
| FTP, SMTP, port 8000 | Passive sniffer sends RST and adds a temporary REJECT rule | Detection and containment. A short transfer can finish before the reset |
| DNS | Passive sniffer drops **later** queries for that parent domain | Detection and containment. The first query leaves |

| Data type | Detection | Default |
|---|---|---|
| CNIC | `12345-1234567-1`, or 13 digits beside a CNIC keyword | block |
| Credit card | 13 to 19 digits, issuer prefix and Luhn | block |
| API key | AWS, Google, GitHub, Stripe, Slack formats and `api_key=` assignments | block |
| Password | `password=`, `pwd:` and similar, including form fields | alert |
| DNS tunnelling | a long label **or** high entropy: alert. **Both**: block | alert / block |

Edit `config/policy.json` to change rules, thresholds (`max_label_length`, `min_entropy`) and trusted destinations, then restart the sniffer and proxy. A trusted **domain** is honoured only if the gateway resolves it to the real destination IP, so a forged `Host` header does not bypass the policy.

## 2. VMware network

In *Virtual Network Editor*, make **VMnet2** and **VMnet3** *Host-only*, with *Connect a host virtual adapter* and DHCP both off.

| VM | Adapters | Address | Gateway |
|---|---|---|---|
| Client | VMnet2 | 192.168.50.10/24 | 192.168.50.1 |
| Gateway | VMnet2 (ens33), VMnet3 (ens34), plus a temporary NAT adapter for installation | .50.1 and .60.1 | none on ens33/ens34 |
| Lab server | VMnet3 | 192.168.60.10/24 | 192.168.60.1 |

Check interface names with `ip -br link`. On the gateway, create `/etc/netplan/60-dlp.yaml`:

```yaml
network:
  version: 2
  ethernets:
    ens33: {addresses: [192.168.50.1/24], dhcp4: false}
    ens34: {addresses: [192.168.60.1/24], dhcp4: false}
```

```bash
sudo chmod 600 /etc/netplan/60-dlp.yaml && sudo netplan apply
```

Temporary addresses on the client and server (they reset on reboot; `ens33` may differ):

```bash
# client
sudo ip addr add 192.168.50.10/24 dev ens33 && sudo ip link set ens33 up && sudo ip route replace default via 192.168.50.1
# lab server
sudo ip addr add 192.168.60.10/24 dev ens33 && sudo ip link set ens33 up && sudo ip route replace default via 192.168.60.1
```

## 3. Install and test (gateway)

```bash
unzip dlp-gateway.zip && cd dlp-gateway
bash scripts/setup_gateway.sh              # needs internet; asks for the dashboard password
.venv/bin/python -m unittest discover -s tests -v
```

Remove or disconnect the NAT adapter afterwards.

## 4. NAT and transparent redirect (gateway)

```bash
sudo bash scripts/firewall.sh up
```

The script runs these commands (plus the `DLP_BLOCK` chain and NIC offload settings):

```bash
sudo sysctl -w net.ipv4.ip_forward=1
sudo iptables -t nat -A POSTROUTING -s 192.168.50.0/24 -o ens34 -j MASQUERADE
sudo iptables -t nat -A PREROUTING -i ens33 -p tcp --dport 80  -j REDIRECT --to-ports 8080
sudo iptables -t nat -A PREROUTING -i ens33 -p tcp --dport 443 -j REDIRECT --to-ports 8080
sudo iptables -A FORWARD -i ens33 -o ens34 -j ACCEPT
sudo iptables -A FORWARD -i ens34 -o ens33 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
sudo iptables -I FORWARD -i ens33 -p udp --dport 443 -j DROP     # stop QUIC bypass
```

Different interface names: `sudo IN_IF=ens37 OUT_IF=ens38 bash scripts/firewall.sh up`, and pass the same `--iface` to the sniffer. Undo with `sudo bash scripts/firewall.sh down`.

## 5. Run

**Lab server VM** (copy `scripts/lab_server.py` to it; needs `openssl`):

```bash
sudo python3 lab_server.py --bind 192.168.60.10
```

**Gateway**, three terminals in the `dlp-gateway` folder:

```bash
# 1: HTTP/HTTPS proxy (--ssl-insecure only because the lab server is self-signed)
.venv/bin/mitmdump --mode transparent --showhost --listen-port 8080 \
    --set connection_strategy=lazy --ssl-insecure -s src/proxy_addon.py
# 2: sniffer. Without --enforce it only logs what it would do
sudo .venv/bin/python -m src.capture --iface ens33 --enforce
# 3: dashboard, then open http://127.0.0.1:5000 on the gateway
.venv/bin/python -m src.dashboard.app
```

To open the dashboard from your host PC, tunnel over SSH (`ssh -L 5000:127.0.0.1:5000 user@gateway`). Do not expose it to the client network.

**Client VM** (copy `scripts/traffic_generator.py` to it):

```bash
python3 traffic_generator.py --server 192.168.60.10
sleep 65                                   # let the temporary block rules expire
python3 traffic_generator.py --server 192.168.60.10 --only stream   # mid-transfer RST demo
```

**HTTPS:** mitmproxy creates its CA on first run. Copy only the certificate, `~/.mitmproxy/mitmproxy-ca-cert.pem`, to the client (never the private key), then:

```bash
python3 traffic_generator.py --server 192.168.60.10 --only http --https --cafile mitmproxy-ca-cert.pem
```

Expected: the clean POST is delivered; CNIC, API key and card over HTTP return `BLOCKED (403)`; the password is delivered and alerted; the streamed SMTP message is cut off.

## 6. Wireshark proof

Install with `sudo apt install wireshark tshark`. Start both captures **before** generating traffic:

```bash
sudo tshark -i ens33 -w /tmp/inside.pcapng     # client side
sudo tshark -i ens34 -w /tmp/outside.pcapng    # server side
```

| Capture | Display filter | What it shows |
|---|---|---|
| inside | `http.request.method == "POST"` | the client did send the data |
| inside | `http.response.code == 403` | the gateway blocked it |
| outside | `http contains "35202-1234567-1"` | **no packets**: the CNIC never left over HTTP |
| both | `tcp.flags.reset == 1` | resets on FTP and SMTP |
| inside | `dns.qry.name contains "exfil"` | tunnelling queries |
| outside | `dns.qry.name contains "exfil"` | after the block, later queries are absent |

For the last row, run `--only dns` twice within 60 seconds: the second run's queries appear inside only. Cleartext FTP and SMTP content may appear outside, because that path is passive.

## 7. Dashboard

Filter by risk, action and type, export the CSV audit report, and use **Decrypt** (asks for your password again; each access is recorded in `access_log`). Tables show masked values only. Raw matches exist only as AES-256-GCM ciphertext. The key is `data/secret.key` (or the `DLP_KEY` environment variable). Losing it makes evidence unreadable.

## 8. Prove that tampering breaks the hash chain

Each entry stores `prev_hash` and `entry_hash = SHA-256(all fields + prev_hash)`.

```bash
.venv/bin/python -m src.storage verify                    # "ok": true
cp data/dlp.db /tmp/dlp-before.db                         # stop sniffer and proxy first
sudo apt install -y sqlite3
sqlite3 data/dlp.db "SELECT id, action FROM events LIMIT 5;"
sqlite3 data/dlp.db "UPDATE events SET action='allow', risk='low' WHERE id=2;"
.venv/bin/python -m src.storage verify                    # "ok": false, "bad_id": 2
```

Reload the dashboard: the banner turns red. Setting the original `action` and `risk` back makes verification pass again. Deleting a middle row (`DELETE FROM events WHERE id=2;`) or the newest rows also fails, the latter because the chain head is signed with HMAC.

Limit: someone holding both the database **and** the key, or restoring an older copy of the whole database, can evade this. In production, send the chain head to a separate server.

## 9. Known limitations

- FTPS, SMTP STARTTLS, SSH, VPNs and DNS-over-HTTPS are not decrypted. HTTP on unlisted ports is not inspected.
- IPv6 and IP fragments are not inspected. Disable IPv6 in the lab.
- Archives, images and Office files are not unpacked. Encoding or splitting data can evade regex detection.
- Certificate-pinned applications fail behind the proxy.
- The parent domain is taken as the last two labels (no public suffix list).
- FTP and mail login passwords are deliberately not treated as leaks.
- Flask's built-in server is for the lab only.
- Versions are pinned for Python 3.10+ compatibility with mitmproxy 11.0.2. Review them for security updates before any use outside the lab.

## 10. Packaging

```bash
python3 build_zip.py        # or: bash build_zip.sh
```

Excludes virtual environments, caches, the database, keys, certificates, logs and captures.
