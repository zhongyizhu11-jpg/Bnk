# iWAN 网关与移动客户端

[最新 Linux 安装包](https://github.com/zhongyizhu11-jpg/Bnk/releases/latest) · [直接下载 v0.4.1 一键安装脚本](https://github.com/zhongyizhu11-jpg/Bnk/releases/download/linux-v0.4.1/iwan-install.sh) · [验证记录与面板截图](docs/gateway/README.md) · [历史测试包](https://github.com/zhongyizhu11-jpg/Bnk/releases/tag/linux-v0.4.0-beta.6) · [Linux 管理手册](apps/linux/README.md) · [Android ARM64 和 x86_64](apps/android/README.md) · [iOS 本地签名](Signing/README.md)

## Linux VPS 一键安装

**首次安装**时，把下面整段一次复制到 VPS 的 SSH 终端执行。命令先检查 APT 依赖，再下载并校验 v0.4.1 安装脚本。确认面板可访问后才打印成功和登录步骤。

```bash
bash <<'BNK_INSTALL'
set -euo pipefail
run=()
if [ "$(id -u)" -ne 0 ]; then run=(sudo); fi
if ! "${run[@]}" apt-get check; then
  printf '%s\n' 'APT 依赖检查失败，Bnk 尚未安装。先预览修复：sudo apt-get -s --fix-broken --no-remove install' >&2
  exit 1
fi
command -v curl >/dev/null || { echo '缺少 curl，请先安装 curl。' >&2; exit 1; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
curl -fsSL --retry 3 https://github.com/zhongyizhu11-jpg/Bnk/releases/download/linux-v0.4.1/iwan-install.sh -o iwan-install.sh
printf '%s  %s\n' '1f478ca1e95beeacb4012067dad3a5c9ba8842c400f78b165373b9cee2b36391' iwan-install.sh | sha256sum -c -
if ! "${run[@]}" bash iwan-install.sh --no-login; then
  echo '安装未完成，请查看上方第一条错误。' >&2
  exit 1
fi
if ! systemctl is-active --quiet iwan-panel || ! curl -fsS --retry 4 --retry-connrefused --max-time 5 http://127.0.0.1:18770/ -o /dev/null || ! "${run[@]}" test -s /etc/iwan-gateway/admin.key; then
  echo '面板尚未就绪，请在 VPS 执行：systemctl status iwan-panel --no-pager' >&2
  exit 1
fi
printf '\n%s\n' 'Bnk 安装完成，管理面板已就绪。' '在 VPS 查看登录密钥：sudo cat /etc/iwan-gateway/admin.key（root 可省略 sudo）' '在电脑终端开启转发：ssh -N -L 127.0.0.1:18770:127.0.0.1:18770 用户名@VPS公网IP' '在手机 SSH 客户端配置本地端口转发：本地 18770 → VPS 127.0.0.1:18770' '保持 SSH 转发，在同一设备打开 http://127.0.0.1:18770，输入管理密钥后点「添加线路」。'
BNK_INSTALL
```

如果看到 `Unmet dependencies`，先运行 `sudo apt-get -s --fix-broken --no-remove install` 查看修复计划。确认后去掉 `-s` 执行，修复成功后再重贴安装命令。`--no-remove` 会在需要卸载现有包时退出。`root` 可省略 `sudo`。已有网关时，先备份配置、密钥和规则集并保持面板运行，再将上面命令中的 `--no-login` 改成 `--upgrade`。脚本源码见 [`apps/linux/oneclick.sh`](apps/linux/oneclick.sh)。

### 安装后登录面板

1. 在 VPS 上执行 `sudo cat /etc/iwan-gateway/admin.key` 查看面板管理密钥。
2. 在电脑终端运行 `ssh -N -L 127.0.0.1:18770:127.0.0.1:18770 用户名@VPS公网IP`。手机可在 SSH 客户端设置本地转发，手机本地端口 `18770` 转到 VPS 的 `127.0.0.1:18770`。
3. 保持转发连接，用同一台电脑或手机的浏览器打开 `http://127.0.0.1:18770`，输入管理密钥。登录后点「添加线路」，导入服务商提供的 `iwan.conf`，或填写完整线路参数。管理端口 `18770` 只通过 SSH 转发访问。

手机通过加密代理连接自有 Linux VPS，VPS 运行派网授权客户端。手机只保存网关的代理配置，派网账号留在 VPS。可给不同用户单独发放订阅。

**准备线路。** 先确认服务商允许 Linux 和所需的转发，并取得官方 iwan.conf 或入口、端口、MTU、SR 路径标签及加密参数。已有站点预设时可直接输入账号密码。仅凭桌面客户端账号暂时无法取回线路。请勿在仓库、工单或聊天中提交密码、配置、订阅和二维码。

| 使用场景 | 操作 |
|---|---|
| iPhone 先用已有客户端 | 在「客户端与订阅」导出 Stash 等对应格式。独立 iOS 构建需 Apple 签名才能安装 |
| 安卓手机 | 安装已签名 APK，进入「配置 → 新建配置」粘贴网关 SS 链接，或导入可信 HTTPS 订阅 |
| 一条线路分配多个出口 | 停止该线路，在「落地池」添加 2 至 16 个落地。进入「业务分流」指定游戏、视频等业务出口，或选择「落地调度」分别设置 TCP 和 UDP 算法 |
| 检查切换结果 | 启用实时管理，在「实时连接」核对业务和出口。修改在线策略后，已有连接可继续走原出口，新连接按新策略分配 |

## 自用网关仪表盘

登录后可直接切换查看专线、启停服务、导入落地和设置分流。点「手机连接」可复制单条 SS 节点或扫码。需要多条线路或定时更新时，在「客户端与订阅」选择相应格式。

![网关仪表盘，本机回环测试数据](docs/gateway/loopback.png)

| 首次使用 | 手机首页 | 新增线路 |
|---|---|---|
| ![初始页](docs/gateway/start.png) | ![仪表盘](docs/gateway/home-mobile.png) | ![三步添加](docs/gateway/add.png) |

以上为本机回环流量和测试配置，未登录派网。管理面板仅限本机访问，远程操作请使用 SSH 隧道。

当前主分支供部署验证，历史测试包未包含后续的多级编排、规则集及主机凭据加密。真实派网认证、手机实机、跨网恢复、游戏表现及端到端 DNS 防泄漏仍需在实际部署环境中验证。

# iWAN Mobile 研究工程
基于 https://github.com/SagerNet/sing-box-for-apple 提交 00bfe02b2529275b349a2e74f8fff9e672ecfb81 修改，遵守原 GPL-3.0-or-later，见 LICENSE。Frameworks/Runestone 来自 https://github.com/nekohasekai/Runestone 提交 baeb3cbf8332d26b4f7b4c175a01f288ebbf3e7f，保留原许可。保留上游 README 和各平台目录。本项目与派网无官方关联。2026-12-13 修改了 NewProfileView、NewProfileViewModel、项目显示名和标识，新增配置检查及本地构建、签名脚本。
## 范围
新建本地空白配置时启用双跳。仅接受两台支持 AES-128-GCM 的 Shadowsocks 节点的 IP、端口、密码。配置在共享目录以明文 JSON 存放。TUN 双栈、DNS 劫持、Cloudflare DoH/DoT 经落地转发，默认不直连局域网。沿用上游 VPN 扩展、订阅和本地化。未实现派网认证、六算法自动调度、游戏优化或完整中文覆盖。未验证真实 DNS 防泄漏、真机连接或签名。
## Mac 构建
使用新版完整 Xcode、Go、Python 3、make。为 SFI 及嵌入扩展准备 Apple 开发签名、注册设备、App Groups、iCloud 和 Network Extensions 等工程声明的能力。选择自己唯一的反向域名标识。仅在本地终端设置 TEAM_ID、DEVICE_UDID 和 BUNDLE_BASE 三个环境变量并执行 ./build-ios.sh 。脚本从 SagerNet 下载指定提交、安装 Go 构建工具、编译 Libbox，再尝试归档及开发签名导出。已有 Libbox.xcframework 时跳过构建核心。上游 Apple 与核心提交兼容性、依赖和签名流程未在 Mac 验证。不会自动申请证书。不要使用上游发布或上传命令。
## 检查
python3 verify_config.py /path/to/sing-box 读取 Swift 内嵌模板，由 Python 补入测试节点及选项后执行 check。Linux 1.12.12 四组通过。这不执行 Swift 代码，也不能验证移动核心版本。本仓库不含独立实验室测试包。

## GitHub Actions
首次获取请运行 git clone --recursive https://github.com/zhongyizhu11-jpg/Bnk.git 。检查工作流在 macOS 上编译未签名的 iPhone 应用并检查扩展。构建通过仅表示编译成功。签名导出在本地进行，不要提交证书、设备信息或订阅。

## 2c08842 开发构建
从「新建配置」选择本地空白文件，启用双跳代理，在自定义分流规则内按行输入。DNS 先接管，其后按顺序首次命中，接着可选局域网直连，其他连接走双跳。ENTRY 仅为 Shadowsocks 首跳，不能提供派网认证。

```
DOMAIN-SUFFIX,example.org,REJECT
DST-PORT,443,CHAIN
NETWORK,udp,ENTRY
```

支持 DOMAIN、DOMAIN-SUFFIX、DOMAIN-KEYWORD、IP-CIDR、IP-CIDR6、SRC-IP-CIDR、SRC-PORT、DST-PORT、NETWORK。动作可选 DIRECT、ENTRY、CHAIN、REJECT、REJECT-DROP。快速输入上限 256 KiB。域名规则依赖核心能识别目标域名。配置文件仍包含明文节点密码，不要公开分享。应用侧更新订阅时若收到重载错误，会尝试恢复原配置；断电、进程退出和真机网络恢复尚未验证。开发签名见 Signing/README.md。正式验收见 docs/验收.md。

## 1c82204 节点导入与选路

新建本地空白配置 → Shadowsocks 节点与策略 → 从节点链接导入。粘贴每行一个的 SIP002 链接或整段 Base64 编码列表。支持 Base64 用户信息、数字 IPv4 和方括号 IPv6、AES-128-GCM、AES-256-GCM、ChaCha20-IETF-Poly1305。暂不接受域名服务器、插件参数和旧式整条加密链接。输入区及本地配置含敏感信息，勿截屏或公开分享。

- 顺序串联按行排列 1–8 跳，拒绝重复地址和端口。ENTRY 仅用于至少两跳。CHAIN 表示完整串联或当前策略组。
- 手动选择和测速优选最多 256 个节点，完全相同的节点去重，按顺序编号。手动选择默认首个节点。
- 测速优选使用 sing-box URLTest，通过各节点请求 https://www.gstatic.com/generate_204 ，间隔 5 分钟，容差 50 ms。未验证外部测速、真实故障切换和游戏表现。
- 新增 PORT-RANGE,8000-9000,CHAIN 和 SRC-PORT-RANGE,1024-65535,DIRECT 等端口范围。PROTOCOL 支持 http、tls、quic、stun、ssh 和 bittorrent，依赖流量识别。

在 macOS 上复测以下测试数据，要求本机可用回环端口 31701–31703 和 31710，且 PATH 包含 sing-box。脚本仅使用测试生成器的固定数据。它校验三套配置，替换测试入站及路由后验证三跳和默认选择的 TCP/UDP 路径，不测试用户自定义分流命中。
```bash
swiftc ApplicationLibrary/Views/Profile/ChainRules.swift ApplicationLibrary/Views/Profile/ChainImport.swift tests/rules/main.swift -o /tmp/iwan-rules
/tmp/iwan-rules | python3 tests/rules/loopback.py
```

## Linux 网关
[部署说明](apps/linux/README.md) · 派网 Linux 客户端、按接口绑定的 sing-box、Stash 配置导出。测试包不含商用客户端或账号，安装时核验厂商压缩包 SHA-256。不得把服务端配置、真实节点密码或生成的 YAML 提交到公开仓库。

## 多客户端网关与混合链路
Linux 已加入中文管理面板和独立订阅入口，见 [安装及格式支持表](apps/linux/README.md)。生成的各客户端文件共享节点清单，代理凭据与派网登录分开。面板不应对公网开放。
iOS 54b931f 增加 VLESS、VMess 和 Trojan TLS 链接导入与可选 Fake-IP。仅支持指定的 IP 节点及 TCP、WebSocket 选项，不支持直接导入任意第三方配置。上面的 Swift 测试现在还会输出 12 组混合配置，loopback.py 需要 OpenSSL 及 sing-box，另使用回环端口 31711、31801–31803。回环测试验证混合链路 TCP/UDP 与 A/AAAA 虚拟地址，不是公网或真机验收。
