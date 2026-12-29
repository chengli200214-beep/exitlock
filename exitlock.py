#!/usr/bin/env python3
"""Deploy and use one protected Linux network namespace."""

import argparse
import base64
import getpass
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import subprocess
import sys


NS = "exitlock"
DEV = "exlwg0"
STATE = Path.home() / ".config/exitlock"
PROFILE = STATE / "client.conf"


def run(*args, **kwargs):
    return subprocess.run(args, check=True, text=True, **kwargs)


def port(prompt, default=None):
    raw = input(prompt).strip()
    number = int(raw) if raw else default
    if number is None or not 1 <= number <= 65535:
        raise ValueError("Port must be between 1 and 65535.")
    return number


def save(path, content):
    temp = path.with_suffix(".new")
    with open(temp, "w", opener=lambda p, f: os.open(p, f | os.O_NOFOLLOW, 0o600)) as file:
        os.fchmod(file.fileno(), 0o600)
        file.write(content)
    temp.replace(path)


def deploy(split=None):
    if sys.platform != "linux" or os.getuid() == 0:
        sys.exit("Run as a regular Linux user with sudo access.")
    vps = str(ipaddress.IPv4Address(input("VPS IPv4: ").strip()))
    ssh_port = port("SSH port [22]: ", 22)
    user = input("SSH user [root]: ").strip() or "root"
    if not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_-]*", user):
        sys.exit("Invalid SSH username.")
    wireguard_port = port("VPS WireGuard UDP port [51820]: ", 51820)
    protocol = input("Upstream proxy protocol, socks5 or http [socks5]: ").strip().lower() or "socks5"
    proxy_types = {"socks5": "socks", "http": "http"}
    if protocol not in proxy_types:
        sys.exit("Choose socks5 or http.")
    upstream = {
        "type": proxy_types[protocol],
        "ip": str(ipaddress.IPv4Address(input("Upstream proxy IPv4: ").strip())),
        "port": port("Upstream proxy port: "),
        "username": input("Upstream proxy username: "),
        "password": getpass.getpass("Upstream proxy password: "),
    }

    os_release = platform.freedesktop_os_release()
    if (os_release["ID"], os_release["VERSION_ID"]) not in {("debian", "12"), ("ubuntu", "24.04")}:
        sys.exit("Supported clients are Debian 12 and Ubuntu 24.04.")
    packages = {"ip": "iproute2", "wg": "wireguard-tools", "ssh": "openssh-client", "curl": "curl"}
    missing = [package for tool, package in packages.items() if not shutil.which(tool)]
    if missing:
        run("sudo", "apt-get", "update", "-qq")
        run("sudo", "apt-get", "install", "-yq", "--no-install-recommends", *missing)
    else:
        run("sudo", "-v")
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    private_file = STATE / "client.key"
    if not private_file.exists():
        save(private_file, run("wg", "genkey", capture_output=True).stdout)
    private = private_file.read_text()
    public = run("wg", "pubkey", input=private, capture_output=True).stdout.strip()
    source = Path(__file__).with_name("server.py").read_text(encoding="utf-8")
    command = ("sudo -n " if user != "root" else "") + "python3 -c " + shlex.quote(source)
    result = run(
        "ssh", "-T", "-o", "StrictHostKeyChecking=ask", "-o", "ConnectTimeout=15", "-p", str(ssh_port),
        f"{user}@{vps}", command,
        input=json.dumps({"client_public": public, "listen_port": wireguard_port,
                          "upstream": upstream, "split": split}),
        stdout=subprocess.PIPE,
    )
    server_public = json.loads(result.stdout)["server_public"]
    if len(base64.b64decode(server_public, validate=True)) != 32:
        sys.exit("VPS returned an invalid WireGuard key.")
    save(PROFILE, f"""[Interface]
PrivateKey = {private.strip()}

[Peer]
PublicKey = {server_public}
Endpoint = {vps}:{wireguard_port}
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
""")
    up()
    print("Checking the public IP used for api.ipify.org from inside ExitLock.", flush=True)
    run("sudo", "ip", "netns", "exec", NS, "curl", "-q", "--noproxy", "*", "--max-time", "15",
        "--retry", "2", "--retry-max-time", "30", "-fsS", "https://api.ipify.org")
    print()


def up():
    if not PROFILE.is_file():
        sys.exit("Run deploy to create a profile first.")
    if Path("/run/nscd/socket").is_socket():
        sys.exit("Stop the host nscd service before using ExitLock. Its shared DNS socket can cross network namespaces.")
    run("sudo", sys.executable, str(Path(__file__).resolve()), "_up", input=PROFILE.read_text())


def root_up():
    if os.geteuid() != 0:
        sys.exit("This operation needs sudo.")
    known_names = run("ip", "netns", "list", capture_output=True).stdout.splitlines()
    if any(line.split()[0] == NS for line in known_names):
        run("ip", "netns", "exec", NS, "wg", "setconf", DEV, "/dev/stdin", input=sys.stdin.read())
        return

    resolver_dir = Path("/etc/netns") / NS
    resolver_dir.mkdir(parents=True, exist_ok=True)
    save(resolver_dir / "resolv.conf", "nameserver 10.87.0.1\noptions timeout:2 attempts:2\n")
    switch = Path("/etc/nsswitch.conf").read_text()
    switch = re.sub(r"(?m)^hosts:.*$", "", switch).rstrip() + "\nhosts: files dns\n"
    save(resolver_dir / "nsswitch.conf", switch)
    for filename in ("resolv.conf", "nsswitch.conf"):
        (resolver_dir / filename).chmod(0o644)

    run("ip", "netns", "add", NS)
    try:
        run("ip", "link", "add", DEV, "type", "wireguard")
    except subprocess.CalledProcessError:
        run("ip", "netns", "del", NS)
        raise
    try:
        run("ip", "link", "set", DEV, "netns", NS)
        run("ip", "netns", "exec", NS, "wg", "setconf", DEV, "/dev/stdin", input=sys.stdin.read())
        run("ip", "netns", "exec", NS, "sysctl", "-qw", "net.ipv6.conf.all.disable_ipv6=1")
        run("ip", "-n", NS, "link", "set", "lo", "up")
        run("ip", "-n", NS, "addr", "add", "10.87.0.2/30", "dev", DEV)
        run("ip", "-n", NS, "link", "set", DEV, "mtu", "1380", "up")
        run("ip", "-n", NS, "route", "add", "default", "dev", DEV)
    except subprocess.CalledProcessError:
        subprocess.run(["ip", "-n", NS, "link", "del", DEV], stderr=subprocess.DEVNULL)
        subprocess.run(["ip", "link", "del", DEV], stderr=subprocess.DEVNULL)
        run("ip", "netns", "del", NS)
        raise


def main():
    if len(sys.argv) >= 2 and sys.argv[1] == "_up":
        root_up()
        return
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    install = sub.add_parser("deploy")
    install.add_argument("--split", choices=("tokyo", "singapore", "lax"), nargs="?", const="tokyo",
                         help="Split traffic between the VPS and residential proxy (default profile: tokyo).")
    for action in ("up", "down", "status"):
        sub.add_parser(action)
    launch = sub.add_parser("run", help="Run an unprivileged command inside the isolated network")
    launch.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if args.action == "deploy":
        deploy(args.split)
    elif args.action == "up":
        up()
    elif args.action == "down":
        run("sudo", "ip", "-n", NS, "link", "del", DEV)
        run("sudo", "ip", "netns", "del", NS)
    elif args.action == "status":
        run("sudo", "ip", "netns", "exec", NS, "wg", "show", DEV)
    else:
        command = args.command
        if command and command[0] == "--":
            command = command[1:]
        if not command or os.getuid() == 0:
            parser.error("run requires a command and a regular user.")
        if Path("/run/nscd/socket").is_socket():
            sys.exit("Stop the host nscd service before using ExitLock. Its shared DNS socket can cross network namespaces.")
        user = getpass.getuser()
        os.execvp("sudo", [
            "sudo", "--", "ip", "netns", "exec", NS, "setpriv", "--reuid", str(os.getuid()),
            "--regid", str(os.getgid()), "--init-groups", "--no-new-privs",
            "env", "-u", "http_proxy", "-u", "https_proxy", "-u", "all_proxy",
            "-u", "HTTP_PROXY", "-u", "HTTPS_PROXY", "-u", "ALL_PROXY",
            f"HOME={Path.home()}", f"USER={user}", f"LOGNAME={user}", f"PATH={os.environ.get('PATH', os.defpath)}",
            *command,
        ])


if __name__ == "__main__":
    try:
        main()
    except (ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"ExitLock: {error}")
