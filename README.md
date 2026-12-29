# ExitLock

ExitLock 为 AI 编程助手、命令行 AI 工具和自动化脚本提供一个纯净、可控的网络环境。填入 VPS 的 SSH 信息和家宽代理信息，部署器就会自动配置分流。匹配海外 AI 规则的连接和 DNS 查询走家宽，其他连接按规则从 VPS 访问。

部署器通过 SSH 将 Linux VPS 接入你已有的家宽代理，并在本机建立独立的 Linux 网络环境。用 `run` 启动的工具通过 WireGuard 接入这条链路，宿主机上的其他程序照常联网。

```text
隔离环境中的程序 → WireGuard → VPS 上的 sing-box
                              ├─ 家宽代理 → 海外 AI 等指定服务、DoH 解析器
                              └─ VPS 出口 → 其他网站和服务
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

按提示填写两组信息。

1. **VPS** 的 IPv4、SSH 端口和用户名。SSH 使用已有密钥，或由 OpenSSH 提示输入密码。首次连接时请核对主机指纹。
2. **家宽代理** 的协议、IPv4、端口、用户名和密码。

部署器自动使用 WireGuard 的 `51820/udp` 端口。已有服务器使用自定义端口时，可以用 `python3 exitlock.py deploy --wg-port 端口号` 指定。部署完成后，程序会通过 `api.ipify.org` 显示家宽出口 IPv4。固定出口需要代理供应商提供固定 IP。

```bash
python3 exitlock.py run -- curl -fsS https://api.ipify.org
python3 exitlock.py run -- bash
python3 exitlock.py status
```

在上面启动的 Bash 内运行的命令会继承隔离网络。本机重启后用 `python3 exitlock.py up` 恢复环境。用 `python3 exitlock.py down` 移除隧道时，已经运行在环境内的程序也会失去外网连接。

当前每台 VPS 配置一个 WireGuard 客户端。从同一本机重新部署可以更新代理信息。换电脑重新部署会替换旧客户端。首次部署使用新的 VPS 时，无需准备域名或证书。

## 分流规则

每次部署都会自动启用同一套规则。实际出口由你填写的 VPS 和家宽代理决定。

| 出口 | 流量 |
| --- | --- |
| 家宽代理 | 海外 AI 规则命中的服务、指定 IP 段、部分验证和支付域名、`api.ipify.org`、DNS 查询 |
| VPS | 国内 AI、支付宝、微信支付、银联、币安、国内测速，以及未命中家宽规则的其他连接 |

海外 AI 规则优先于通用的 `.cn`、中国域名和 IP 规则。国际测速和 Google 流量会先匹配家宽规则，未命中时走 VPS。

VPS 通过 DNS 映射、HTTP Host 和 TLS SNI 识别域名，无法读取本机进程名、Windows 路径或 Android 包名。无法识别域名时按目标 IP 匹配。私网地址和 `.local` 域名会被拦截。

部署器会在 VPS 上安装 `python3-yaml` 并下载公开规则，校验配置后启用。规则来源包括 [VPSDance AI](https://github.com/VPSDance/ai-proxy-rules)、[MetaCubeX 地域和站点数据](https://github.com/MetaCubeX/meta-rules-dat/tree/sing/geo)、[国内测速](https://kelee.one/Tool/Clash/Rule/SpeedtestChina.yaml)、[国际测速](https://kelee.one/Tool/Clash/Rule/SpeedtestInternational.yaml) 和 [IPverse ASN 网段](https://github.com/ipverse/asn-ip)。

## 网络行为

- IPv6 在客户端环境内禁用。普通 UDP（包括 QUIC）被丢弃，仅 DNS 是例外。浏览器等需能回退到 TCP。
- TCP 和 UDP 的 53 端口都被导向同一个 DNS 入口，通过家宽代理访问 DoH 解析器。
- 隧道或 sing-box 中断时，隔离环境失去外网连接。家宽代理中断时，指定走家宽的连接会失败，已经分配给 VPS 的连接仍可使用 VPS 出口。
- 家宽代理的账号密码保存在 VPS 的 root 私有配置中。本机私钥保存在 `~/.config/exitlock/`。WireGuard 加密本机到 VPS 的链路，普通 SOCKS5 和 HTTP CONNECT 的认证在 VPS 到代理这一段由上游协议传输。
- 隔离适用于经 `run` 启动的进程发起的 IP 连接。会把请求委托给宿主机进程的程序需要额外配置，例如通过宿主机的 Unix 套接字调用已有的浏览器、容器守护进程或代理。启用 ExitLock 前需要停用宿主机的 `nscd`，它的本地套接字可处理跨网络命名空间的 DNS 请求。

## VPS 诊断

```bash
sudo systemctl status exitlock-guard wg-quick@exlwg0 exitlock-proxy
sudo journalctl -u exitlock-proxy -n 50
sudo wg show exlwg0
sudo nft list table inet exitlock
```
