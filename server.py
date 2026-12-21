"""Runs on the VPS over SSH. Input is passed on stdin."""

import base64
import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request


STATE = Path("/etc/exitlock")
WG = Path("/etc/wireguard/exlwg0.conf")
SYSTEMD = Path("/etc/systemd/system")
BOX_VERSION = "1.14.10"
BOX_ASSETS = {
    "x86_64": ("amd64", "735c69efe07748af75f29ab5cb6c75b233980cc8591cb8439b037e2d1d1d00ef"),
    "aarch64": ("arm64", "93eb704158172adbc85b44670a3dc547db43efd4613a99400e84fdc079de7578"),
}


def run(*args, data=None):
    return subprocess.run(args, input=data, text=True, stdout=sys.stderr, check=True)


def write(path, content, mode=0o600):
    if path.exists() and path.read_bytes() == content and path.stat().st_mode & 0o777 == mode:
        return False
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as temp:
        os.fchmod(temp.fileno(), mode)
        temp.write(content)
    os.replace(temp.name, path)
    return True


def proxy_config(upstream):
    outbound = {"type": upstream["type"], "tag": "exit", "server": upstream["ip"],
                "server_port": upstream["port"], "username": upstream["username"],
                "password": upstream["password"]}
    if outbound["type"] == "socks":
        outbound.update(version="5", network="tcp")
    return {
        "log": {"level": "warn"},
        "dns": {"servers": [{
            "type": "https", "tag": "doh", "server": "1.1.1.1", "server_port": 443,
            "tls": {"enabled": True, "server_name": "cloudflare-dns.com"}, "detour": "exit",
        }], "final": "doh"},
        "inbounds": [
            {"type": "redirect", "tag": "tcp", "listen": "10.87.0.1", "listen_port": 15080},
            {"type": "direct", "tag": "dns", "listen": "10.87.0.1", "listen_port": 1053},
        ],
        "outbounds": [outbound],
        "route": {"rules": [
            {"inbound": "dns", "action": "hijack-dns"},
            {"ip_is_private": True, "action": "reject"},
        ], "final": "exit"},
    }


def firewall():
    return """add table inet exitlock
flush table inet exitlock
table inet exitlock {
    chain prerouting {
        type nat hook prerouting priority dstnat; policy accept;
        iifname "exlwg0" meta nfproto ipv4 udp dport 53 redirect to :1053
        iifname "exlwg0" meta nfproto ipv4 tcp dport 53 redirect to :1053
        iifname "exlwg0" meta nfproto ipv4 meta l4proto tcp redirect to :15080
    }
    chain input {
        type filter hook input priority filter - 10; policy accept;
        iifname "exlwg0" ip daddr 10.87.0.1 ct status dnat udp dport 1053 accept
        iifname "exlwg0" ip daddr 10.87.0.1 ct status dnat tcp dport { 1053, 15080 } accept
        iifname "exlwg0" drop
        ip daddr 10.87.0.1 udp dport 1053 drop
        ip daddr 10.87.0.1 tcp dport { 1053, 15080 } drop
    }
    chain forward {
        type filter hook forward priority filter - 10; policy accept;
        iifname "exlwg0" drop
        oifname "exlwg0" drop
    }
}
"""


GUARD_UNIT = """[Unit]
Description=ExitLock ingress and forwarding rules
After=nftables.service
Before=wg-quick@exlwg0.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /etc/exitlock/server.nft
ExecReload=/usr/sbin/nft -f /etc/exitlock/server.nft
"""

PROXY_UNIT = """[Unit]
Description=ExitLock proxy and DNS over HTTPS
Requires=exitlock-guard.service wg-quick@exlwg0.service
After=exitlock-guard.service wg-quick@exlwg0.service

[Service]
DynamicUser=yes
LoadCredential=proxy.json:/etc/exitlock/proxy.json
ExecStart=/etc/exitlock/sing-box run -c %d/proxy.json
NoNewPrivileges=yes
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
"""


def main():
    if os.geteuid() != 0 or not Path("/run/systemd/system").is_dir():
        sys.exit("VPS must run systemd and allow root or passwordless sudo.")
    asset_info = BOX_ASSETS.get(platform.machine())
    if asset_info is None:
        sys.exit("Supported VPS architectures are amd64 and arm64.")
    arch, expected = asset_info
    os_release = platform.freedesktop_os_release()
    if (os_release["ID"], os_release["VERSION_ID"]) not in {("debian", "12"), ("ubuntu", "24.04")}:
        sys.exit("Supported VPS releases are Debian 12 and Ubuntu 24.04.")
    request = json.load(sys.stdin)
    public_key = request["client_public"]
    if len(base64.b64decode(public_key, validate=True)) != 32:
        sys.exit("Invalid WireGuard public key.")
    port = int(request["listen_port"])
    upstream = request["upstream"]
    upstream["ip"] = str(ipaddress.IPv4Address(upstream["ip"]))
    upstream["port"] = int(upstream["port"])
    if not 1 <= port <= 65535 or not 1 <= upstream["port"] <= 65535 or upstream["type"] not in {"http", "socks"}:
        sys.exit("Invalid port or proxy protocol.")

    os.environ["DEBIAN_FRONTEND"] = "noninteractive"
    run("apt-get", "update", "-qq")
    run("apt-get", "install", "-yq", "--no-install-recommends", "wireguard-tools", "nftables", "ca-certificates")
    STATE.mkdir(mode=0o755, exist_ok=True)
    binary = STATE / "sing-box"
    if not binary.exists():
        asset = f"sing-box-{BOX_VERSION}-linux-{arch}"
        url = f"https://github.com/SagerNet/sing-box/releases/download/v{BOX_VERSION}/{asset}.tar.gz"
        with urllib.request.urlopen(url, timeout=60) as response:
            archive = response.read()
        if hashlib.sha256(archive).hexdigest() != expected:
            sys.exit("sing-box release checksum mismatch.")
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            write(binary, tar.extractfile(f"{asset}/sing-box").read(), 0o755)

    with tempfile.NamedTemporaryFile(mode="w") as temp:
        json.dump(proxy_config(upstream), temp)
        temp.flush()
        run(str(binary), "check", "-c", temp.name)
        proxy_changed = write(STATE / "proxy.json", Path(temp.name).read_bytes())

    private_file = STATE / "server.key"
    if not private_file.exists():
        write(private_file, subprocess.check_output(["wg", "genkey"]))
    private_key = private_file.read_text().strip()
    server_public = subprocess.check_output(["wg", "pubkey"], input=private_key + "\n", text=True).strip()
    wg_changed = write(WG, f"""[Interface]
Address = 10.87.0.1/30
PrivateKey = {private_key}
ListenPort = {port}

[Peer]
PublicKey = {public_key}
AllowedIPs = 10.87.0.2/32
""".encode())

    write(STATE / "server.nft", firewall().encode())
    write(SYSTEMD / "exitlock-guard.service", GUARD_UNIT.encode(), 0o644)
    write(SYSTEMD / "exitlock-proxy.service", PROXY_UNIT.encode(), 0o644)
    dropin = SYSTEMD / "wg-quick@exlwg0.service.d"
    dropin.mkdir(mode=0o755, exist_ok=True)
    write(dropin / "guard.conf", b"[Unit]\nRequires=exitlock-guard.service\nAfter=exitlock-guard.service\n", 0o644)
    run("nft", "-c", "-f", str(STATE / "server.nft"))
    run("systemctl", "daemon-reload")
    run("systemctl", "reload-or-restart", "exitlock-guard.service")
    ufw = shutil.which("ufw")
    firewall_status = subprocess.check_output(
        [ufw, "status"], text=True, env={**os.environ, "LC_ALL": "C"},
    ) if ufw else ""
    if firewall_status.startswith("Status: active"):
        run(ufw, "allow", f"{port}/udp")
        for protocol, internal_port in (("udp", "1053"), ("tcp", "1053"), ("tcp", "15080")):
            run(ufw, "allow", "in", "on", "exlwg0", "to", "10.87.0.1", "port", internal_port, "proto", protocol)
    if wg_changed:
        run("systemctl", "restart", "wg-quick@exlwg0.service")
    run("systemctl", "enable", "exitlock-proxy.service")
    run("systemctl", "restart" if proxy_changed or wg_changed else "start", "exitlock-proxy.service")
    print(json.dumps({"server_public": server_public}))


if __name__ == "__main__":
    main()
