# ExitLock

ExitLock 为 AI 编程助手、命令行 AI 工具和自动化脚本提供一个纯净、可控的网络环境。这里的「纯净」指网络行为可预期。应用的 TCP 连接和 DNS 查询统一经过指定的家宽出口，环境内禁用 IPv6。隧道或上游代理中断时，环境内的程序会断网，避免流量回退到直连。

部署器通过 SSH 将 Linux VPS 接入你已有的家宽代理，并在本机建立独立的 Linux 网络环境。用 `run` 启动的工具通过 WireGuard 接入这条链路，宿主机上的其他程序照常联网。

```text
隔离环境中的程序 → WireGuard → VPS 上的 sing-box → 家宽代理 → 互联网
隔离环境中的 DNS → WireGuard → VPS 上的 DoH → 同一条家宽代理
```

## 准备

- **本机**为 Debian 12 或 Ubuntu 24.04，需有 Linux 内核 WireGuard 支持、Python 3 和普通用户的 sudo 权限。
- **VPS**为带公网 IPv4 的 Debian 12 或 Ubuntu 24.04，架构为 amd64 或 arm64。需要已有 OpenSSH、Python 3、systemd，以及 root 登录或免密码 sudo 的 SSH 账号。建议使用专用 VPS。
- **家宽代理**为 IPv4 地址加端口，支持账号密码认证的 SOCKS5 或 HTTP CONNECT。HTTP 代理需要允许 CONNECT 到业务目标端口和 DNS 服务的 443 端口。
- **VPS 入站**保留已有 SSH TCP 端口并放行 WireGuard UDP 端口，默认 `51820/udp`。如果 UFW 已启用，部署器会加上所需规则。云安全组或其他自定义防火墙需要允许该 UDP 端口。部署器还会创建独立的 nftables 表。

## 部署和运行

```bash
git clone https://github.com/chengli200214-beep/exitlock.git
cd exitlock
python3 exitlock.py deploy
```

按提示输入 VPS 的 IPv4、SSH 端口和用户名、WireGuard 端口，以及家宽代理的协议、IPv4、端口和凭据。SSH 用现有密钥或由 OpenSSH 提示输入密码。首次连接时请核对 VPS 主机指纹。部署完成后，程序会通过隔离环境访问 `https://api.ipify.org` 并显示实际出口 IPv4。这个地址由家宽代理供应商决定，固定出口需要供应商提供固定 IP。

```bash
python3 exitlock.py run -- curl -fsS https://api.ipify.org
python3 exitlock.py run -- bash
python3 exitlock.py status
```

在上面启动的 Bash 内运行的命令会继承隔离网络。本机重启后用 `python3 exitlock.py up` 恢复环境。用 `python3 exitlock.py down` 移除隧道时，已经运行在环境内的程序也会失去外网连接。

当前每台 VPS 配置一个 WireGuard 客户端。从同一本机重新部署可以更新代理信息。换电脑重新部署会替换旧客户端。首次部署使用新的 VPS 时，无需准备域名或证书。

## 网络行为

- IPv6 在客户端环境内禁用。普通 UDP（包括 QUIC）被丢弃，仅 DNS 是例外。浏览器等需能回退到 TCP。
- TCP 和 UDP 的 53 端口都被导向同一个 DNS 入口，以 HTTPS 方式经家宽代理访问解析器。其他 TCP 连接也只有家宽代理这一条出站路径。
- VPS 关闭隧道接口的普通 IP 转发，只接收导向本机代理的连接。sing-box 或上游失败时，隧道流量没有 VPS 公网直连路径。
- 家宽代理的账号密码保存在 VPS 的 root 私有配置中。本机私钥保存在 `~/.config/exitlock/`。WireGuard 加密本机到 VPS 的链路，普通 SOCKS5 和 HTTP CONNECT 的认证在 VPS 到代理这一段由上游协议传输。
- 隔离适用于经 `run` 启动的进程发起的 IP 连接。会把请求委托给宿主机进程的程序需要额外配置，例如通过宿主机的 Unix 套接字调用已有的浏览器、容器守护进程或代理。启用 ExitLock 前需要停用宿主机的 `nscd`，它的本地套接字可处理跨网络命名空间的 DNS 请求。

## VPS 诊断

```bash
sudo systemctl status exitlock-guard wg-quick@exlwg0 exitlock-proxy
sudo journalctl -u exitlock-proxy -n 50
sudo wg show exlwg0
sudo nft list table inet exitlock
```

项目采用与 [Mintyx](https://github.com/Link2theWorld/mintyx) 类似的 SSH 引导方式，部署实现独立编写。
