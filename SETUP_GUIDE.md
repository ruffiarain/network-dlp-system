# Setup guide: VMware lab (Kali, Ubuntu, Windows Server)

Use fake data only. `README.md` explains the design, rules and limitations. This guide is the exact setup for this lab.

| VM | Role | VMware network | Address |
|---|---|---|---|
| Kali Linux | Client | VMnet2 | 192.168.50.10/24, gateway 192.168.50.1 |
| Ubuntu | DLP gateway | Adapter 1: VMnet2, Adapter 2: VMnet3 | ens33 192.168.50.1, ens37 192.168.60.1 |
| Windows Server 2019 | Target server | VMnet3 | 192.168.60.10/24, gateway 192.168.60.1 |

Interface names can differ. Check with `ip -br link` and replace `ens33` / `ens37` below.

## 1. Install (once, with internet through a NAT adapter)

Ubuntu:

```bash
sudo apt update
sudo apt install -y unzip python3-dev build-essential libffi-dev libssl-dev pkg-config wireshark tshark sqlite3
cd ~/Downloads/dlp-gateway        # the extracted or cloned project folder
bash scripts/setup_gateway.sh     # asks for a dashboard password
.venv/bin/python -m unittest discover -s tests -v   # expect 15 tests, OK
```

Windows Server: install Python 3 from python.org and tick **Add python.exe to PATH**.

## 2. VMware networks (once)

In *Edit > Virtual Network Editor*, add VMnet2 and VMnet3 as **Host-only** with DHCP unticked. Set each VM's adapters as in the table and remove the NAT adapter.

## 3. IP addresses (once)

Ubuntu:

```bash
sudo tee /etc/netplan/60-dlp.yaml >/dev/null <<'EOF'
network:
  version: 2
  ethernets:
    ens33: {addresses: [192.168.50.1/24], dhcp4: false}
    ens37: {addresses: [192.168.60.1/24], dhcp4: false}
EOF
sudo chmod 600 /etc/netplan/60-dlp.yaml && sudo netplan apply
```

Kali:

```bash
sudo nmcli con add type ethernet ifname eth0 con-name dlp ipv4.method manual ipv4.addresses 192.168.50.10/24 ipv4.gateway 192.168.50.1
sudo nmcli con up dlp
```

Windows (PowerShell as Administrator). Turning the firewall off is acceptable only on an isolated host-only lab; turn it back on afterwards.

```powershell
New-NetIPAddress -InterfaceAlias "Ethernet0" -IPAddress 192.168.60.10 -PrefixLength 24 -DefaultGateway 192.168.60.1
Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled False
```

## 4. Copy the helper scripts (once)

Ubuntu, in the project folder: `python3 -m http.server 8001 --directory scripts`

```bash
wget http://192.168.50.1:8001/traffic_generator.py      # on Kali
```
```powershell
cd $HOME\Desktop
Invoke-WebRequest http://192.168.60.1:8001/lab_server.py -OutFile lab_server.py -UseBasicParsing   # on Windows
```

Then stop the Ubuntu server with Ctrl+C.

## 5. Start the lab (every time)

Windows (`net stop http /y` frees port 80):

```powershell
net stop http /y
cd $HOME\Desktop
python lab_server.py --bind 192.168.60.10 --https 0
```

Ubuntu, three terminals, each in the project folder:

```bash
sudo OUT_IF=ens37 bash scripts/firewall.sh up
.venv/bin/mitmdump --mode transparent --showhost --listen-port 8080 --set connection_strategy=lazy -s src/proxy_addon.py
```
```bash
sudo .venv/bin/python -m src.capture --iface ens33 --enforce
```
```bash
.venv/bin/python -m src.dashboard.app      # open http://127.0.0.1:5000, user admin
```

## 6. Test (Kali)

```bash
ping -c 3 192.168.60.10
curl -i -d "msg=hello" http://192.168.60.10/notes               # 200
curl -i -d "cnic=35202-1234567-1" http://192.168.60.10/form     # 403
python3 traffic_generator.py --server 192.168.60.10             # all protocols
sleep 65
python3 traffic_generator.py --server 192.168.60.10 --only stream
```

HTTPS inspection needs the mitmproxy CA certificate on the client (see `README.md`, section 5). It was not set up in this lab.

## 7. Stop

Press Ctrl+C in each server terminal, then shut down (do not suspend) all three VMs.
