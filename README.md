# ExitLock

ExitLock 为 AI 编程助手、命令行 AI 工具和自动化脚本提供一个纯净、可控的网络环境。默认情况下，应用的 TCP 连接和 DNS 查询统一经过指定的家宽出口。也可以开启分流，让指定的 AI 服务走家宽，其余流量按规则从 VPS 访问。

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

按提示输入 VPS 的 IPv4、SSH 端口和用户名、WireGuard 端口，以及家宽代理的协议、IPv4、端口和凭据。SSH 用现有密钥或由 OpenSSH 提示输入密码。首次连接时请核对 VPS 主机指纹。部署完成后，程序会显示访问 `https://api.ipify.org` 时使用的出口 IPv4。固定家宽出口需要代理供应商提供固定 IP。

```bash
python3 exitlock.py run -- curl -fsS https://api.ipify.org
python3 exitlock.py run -- bash
python3 exitlock.py status
```

在上面启动的 Bash 内运行的命令会继承隔离网络。本机重启后用 `python3 exitlock.py up` 恢复环境。用 `python3 exitlock.py down` 移除隧道时，已经运行在环境内的程序也会失去外网连接。

当前每台 VPS 配置一个 WireGuard 客户端。从同一本机重新部署可以更新代理信息。换电脑重新部署会替换旧客户端。首次部署使用新的 VPS 时，无需准备域名或证书。

## 可选分流

部署时选择一套策略。地区名只表示规则组合，实际出口由你填写的 VPS 和家宽代理决定。

| 命令 | 出口策略 |
| --- | --- |
| `python3 exitlock.py deploy` | 全量家宽。重新执行这条命令也可以关闭分流。 |
| `python3 exitlock.py deploy --split` | 默认选东京。海外 AI 服务、指定 IP 段、部分验证和支付域名走家宽，其他流量按规则走 VPS。 |
| `python3 exitlock.py deploy --split singapore` | 与东京策略相同，但目标为 `103.248.229.116` 时优先走 VPS。 |
| `python3 exitlock.py deploy --split lax` | 海外 AI 和 Google 规则命中时走家宽，YouTube 和上述单 IP 优先走 VPS。额外家宽域名列表比东京策略短。 |

三套分流策略都把国内 AI、支付宝、微信支付、银联、币安等域名优先交给 VPS。海外 AI 规则优先于通用的 `.cn`、中国域名和 IP 规则。国内测速走 VPS，国际测速按所选策略判断。东京和新加坡策略下 `api.ipify.org` 走家宽，洛杉矶策略下通常走 VPS。

分流在 VPS 上执行，原 Clash 规则中的 `DIRECT` 对应 VPS 公网出口。VPS 通过 DNS 映射、HTTP Host 和 TLS SNI 识别域名，无法读取本机进程名、Windows 路径或 Android 包名。无法识别域名时按目标 IP 匹配，未命中时走 VPS。私网地址和 `.local` 域名在分流模式下拦截。

每次带 `--split` 部署时，VPS 会安装 `python3-yaml` 并下载公开规则，校验配置后启用。规则来源包括 [VPSDance AI](https://github.com/VPSDance/ai-proxy-rules)、[MetaCubeX 地域和站点数据](https://github.com/MetaCubeX/meta-rules-dat/tree/sing/geo)、[国内测速](https://kelee.one/Tool/Clash/Rule/SpeedtestChina.yaml)、[国际测速](https://kelee.one/Tool/Clash/Rule/SpeedtestInternational.yaml) 和 [IPverse ASN 网段](https://github.com/ipverse/asn-ip)。

## 网络行为

- IPv6 在客户端环境内禁用。普通 UDP（包括 QUIC）被丢弃，仅 DNS 是例外。浏览器等需能回退到 TCP。
- TCP 和 UDP 的 53 端口都被导向同一个 DNS 入口，所有模式下都通过家宽代理访问 DoH 解析器。
- 隧道或 sing-box 中断时，隔离环境失去外网连接。家宽代理中断时，指定走家宽的连接会失败。分流模式下，已经明确分配给 VPS 的连接仍可使用 VPS 出口。
- 家宽代理的账号密码保存在 VPS 的 root 私有配置中。本机私钥保存在 `~/.config/exitlock/`。WireGuard 加密本机到 VPS 的链路，普通 SOCKS5 和 HTTP CONNECT 的认证在 VPS 到代理这一段由上游协议传输。
- 隔离适用于经 `run` 启动的进程发起的 IP 连接。会把请求委托给宿主机进程的程序需要额外配置，例如通过宿主机的 Unix 套接字调用已有的浏览器、容器守护进程或代理。启用 ExitLock 前需要停用宿主机的 `nscd`，它的本地套接字可处理跨网络命名空间的 DNS 请求。

## VPS 诊断

```bash
sudo systemctl status exitlock-guard wg-quick@exlwg0 exitlock-proxy
sudo journalctl -u exitlock-proxy -n 50
sudo wg show exlwg0
sudo nft list table inet exitlock
```
