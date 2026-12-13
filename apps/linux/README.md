# Linux 网关开发版
适用于支持 systemd（建议 252 以上）、glibc、TUN 的 x86-64 或 ARM64 VPS，建议 Debian 12。使用派网授权隧道的前提是服务商允许云机及相应流量转发。未在真实派网账号或 Stash 真机测试。请先用单条线路。可选本机管理面板，暂无自动获取线路列表及 SSO。仅有 Windows 客户端的登录密码和线路名称时，请向运营方确认 Linux 拨号参数是否相同。
## Beta 4 中文管理面板

- 桌面使用左侧导航，手机使用底部导航。通过名称、接口或 IP 查找线路，按接口就绪、未就绪或服务异常筛选。点击整行空白区域或右侧箭头展开一条线路。
- 「概览」列出服务状态、隧道地址、DNS、MTU 和网卡计数。没有测量值时显示横线。接口就绪仅表示检测到对应 IPv4，不证明公网或 UDP 已验证。
- 「落地池」管理默认出口、附加节点、共享关系与固定入口。「业务分流」显示主端口已启用的业务及未匹配流量去向。「设置」集中管理账号、DNS、端口与密钥。
- 「用户与调度」按用户、端口或线路查找个人入口。用量按 UTC 汇总今日、近 7 天和本月，保留最近 93 个采样日。首次升级不回填之前未按日统计的流量，累计限额不会按月清零。
- 「客户端与订阅」提供管理员配置，授权给单个用户时请改用该用户卡片中的个人订阅。

### 升级

新部署使用下面的单文件安装。Beta 1 至 3 用户先对 /etc/iwan-gateway 做安全离线备份，再执行 sudo bash iwan-install.sh --upgrade 。升级会安装 Python YAML、cryptography、qrencode 及新的 systemd 单元，重启面板，不会自动重启原有专线。升级后刷新浏览器页面。旧版运行中的个人入口会继续执行原有逻辑，维护窗口执行 `sudo systemctl try-restart 'iwan-user@*.service'` 以应用手动切换并开始按日统计，已有连接会中断。重新下载或刷新客户端订阅以移除旧策略组，旧静态 Stash.yaml 请用面板新下载的配置替换。涉及用户入口的功能依赖官方安装的带 with_clash_api 的 sing-box。请先用一个测试账号。

### 首次接入和安全

- 优先沿用已登记的 iwan0。新建时优先使用 /etc/iwan-site.json，未找到时可解析 root 所有、权限 0600 的 /etc/sdwan/iwan.conf 的 [iwan0] 段，只读取入口参数和已启用的 SR 密钥，不复制其中的账号密码。需要 server、port、mtu、encrypt、srlinks。缺少参数时仍需运营方提供，不能仅凭账号从未知控制器获取线路。
- 面板仍仅限 SSH 转发。执行 sudo iwan-ops otp 可增设验证器动态码，SHA1、6 位、30 秒。启用后输入管理密钥及动态码，浏览器临时会话一小时有效，退出即撤销。丢失验证器时只能从受信任的 root 终端关闭。管理端和订阅端严禁混用。root 与已登录的管理者有权管理所有用户和线路。
- 若无现成 Caddy 和网站，先完成域名解析，核对 TCP 80/443 端口，再按需执行 sudo iwan-ops https 。需系统包源提供 caddy。命令会安装独立反向代理并触发证书申请，域名可能出现在证书透明度日志中。先确认 TLS 已正常签发。已有网站请按下文手动合并配置，不得代理 18770。不要记录订阅 URL。
- 活跃配置、订阅源及令牌仍以明文保存在 root 专用目录内，建议使用加密卷。订阅内容包含入口密钥，二维码不要发到公共渠道。

### 导入、复用、自动更新

在停止且尚无落地的线路上打开「落地池 → 共享落地池」，选择一条已有落地的独立来源。节点和名称随来源更新，成员保留自己的 DNS、分流和固定端口。手动更改来源前请停止来源和成员线路。节点被分流或固定端口引用时不能移除。解除共享会留下独立副本。自动更新来源可能重启所有受影响的代理。删除来源前请解除共享。

通过「设置 → 加密 DNS」选择 DoH、DoT 或 DoQ，填写同一服务商的公网 IP、端口和证书域名。解析使用对应专线，证书验证保持启用。配置校验不验证上游实际可达性。手机本地 DNS 仍需单独配置。

在停止的线路上打开「落地池 → 批量导入」。支持逐行链接或 Base64，亦可粘贴 Clash proxies 或 sing-box outbounds。可选择从另一条专线复制，仅生成一次独立副本。每条线路最多 16 个落地，空线路的首个节点成为默认出口。支持公网 IP、SS AEAD、SS 2022、Trojan/VLESS/VMess TLS、AnyTLS、Hysteria2、TUIC 和账号型 SOCKS5 的限定参数。部分协议支持 WS、gRPC 和 HTTPUpgrade。SOCKS5 自身不加密。仅导入必要字段，不能转换整份客户端配置。域名服务器、REALITY、混淆、自定义证书等高级选项请勿导入。单次正文 64 KiB，拒绝 YAML 锚点，按出口参数去重。任何一个节点校验失败，整批拒绝。导入后检查并实测节点再分发。

在 VPS 终端按需执行：

```bash
sudo iwan-ops source
sudo iwan-ops sync
sudo iwan-ops timer
```

source 绑定可信 HTTPS 订阅（标准 443、无重定向），再次设置时留空解除。仅允许可信源，远端可以改变后续流量出口。定时更新要求清洗后的名称唯一且非空，使用首次自动导入时记录的名称更新对应节点，保留其分流标签。重名冲突、变更来源或先前已手动导入的节点需管理员核对。新增超限会拒绝整批，源中消失的节点不会自动删除。更新运行中的线路时仅重启对应代理进程，可能中断游戏。启动异常会尝试恢复之前配置，启动成功不保证落地可用。定时任务默认关闭，开启后首轮可能立即运行，随后约每六小时备份再更新。sudo iwan-ops off 关闭定时。查看 journalctl -u iwan-maintenance 。

### 用户与跨专线调度

先保证各线路主入口可用，再在「用户与调度」内添加独立入口、回环统计端口、授权线路及策略，保存后点启用。用户入口使用第一条授权线路的监听和对外地址，实际转发经过本机 SS 到所选线路的主端口，再按该线路的规则出站。只向用户提供「用户与调度」中的个人订阅，通用订阅或原线路节点会绕过个人额度。用户 SS 端口按授权限制来源，不允许公网访问统计端口。每个用户额外运行一个核心进程，最多 32 个，需预留内存。启用会配置开机启动。若要修改被授权线路主入口、重置主密钥或删除线路，先解除用户引用。停用后可更换个人密钥，旧个人链接与密码同时失效，流量计数保留。

自定义规则从上到下匹配，排在游戏域名固定选择和默认出口之前。本地与远程合计最多 512 条、64 KiB。示例需要已授权 iwan0 和 iwan1，AUTO 仅限多线路。

```text
DOMAIN,example.org,REJECT
DOMAIN-SUFFIX,example.net,iwan1
IP-CIDR,192.0.2.0/24,iwan0
DST-PORT,443,AUTO
PORT-RANGE,4000-4200,iwan1
AND,NETWORK=udp;DST-PORT=443,iwan0
NETWORK,udp,iwan0
```

多线 AUTO 兼容旧规则，现为手动切换组。首次启动和进程重启选择首条线路。在活动用户卡片上可切换后续新连接。不会自动测试多个入口。固定出口和匹配到单条线路的规则不跟随手动组。

还支持 DOMAIN-KEYWORD、DOMAIN-REGEX、IP-CIDR6、SRC-IP-CIDR、SRC-PORT、SRC-PORT-RANGE、PROTOCOL、AND、OR、NOT 和 REJECT-DROP。逻辑条件用分号分隔，不嵌套。源地址和端口以网关实际可见值为准。通过 `sudo iwan-ops rules` 绑定可信 HTTPS 纯文本规则文件，`sudo iwan-ops sync` 更新，或启用上述定时任务。按本地、远程、游戏域名、默认调度的顺序匹配。更新会重启受影响的个人入口，可能中断现有连接。无效内容保留旧配置。解除时再次执行 rules 并留空，清除远程规则。删除用户前建议先解绑来源。

每约两秒读取本机核心统计并检查到期和累计上下行流量，达到限制时进程退出。流量按 MiB、累计而非按月重置，取样误差和进程异常可影响统计。统计服务连续失败也会中止入口。历史计数位于 /var/lib/iwan-user-* ，不含在配置备份内。用户到期后如需续用请编辑并重新启用。

### 备份和恢复

sudo iwan-ops backup 将受管配置以 Fernet 加密到 /var/backups/iwan-gateway，保留最近 14 份。务必将 /etc/iwan-backup.key 单独离线保存。备份不含计数、第三方二进制、反代配置、系统服务启用状态和独立预设。恢复需要原密钥、当前已安装的网关和有效配置目录。先关闭定时任务并停止面板、用户、隧道和代理服务，执行 sudo iwan-ops restore /完整路径/backup-文件名.enc ，核对后按提示确认。旧目录保留，恢复会恢复旧订阅和历史密钥，请核对授权并按需换密钥。sudo iwan-ops uninstall 需交互确认，会停止服务及移除受管程序，保留配置、计数、密钥、第三方程序和反代，不应作为彻底擦除使用。

测试边界包括本机多跳 TCP/UDP、手动切换核心出口、用户服务、面板和配置校验。未完成真实运营方登录、手机游戏、生产 HTTPS 部署、长期稳定性和安全审计。未包含 WireGuard 落地、按设备限制、精确限速、自动 MTU、完整远程规则集或 Telegram 通知。


## 新 VPS 单文件安装

适用空白 Debian 12+ 或 Ubuntu 22.04+，需要 systemd、可用 TUN 和 root，支持 amd64/arm64。在可信电脑从 GitHub Actions 的 linux-gateway 构建产物取得 iwan-install.sh，或在本目录执行 bash bundle.sh > iwan-install.sh 。把文件上传至 VPS，在文件所在目录执行：

```bash
sudo bash iwan-install.sh
```

脚本安装依赖并校验派网客户端和 sing-box 1.12.12 的固定 SHA-256，启用仅本机可用的面板。可先用 bash iwan-install.sh --check 仅下载校验。安装不改防火墙或默认路由。SS 默认端口 8388，输入账号前请在安全组和主机防火墙限制可访问的来源，按需允许 TCP、UDP。不要暴露面板端口。脚本不会自动配置 HTTPS 订阅。再次运行使用已安装的登录工具，不用于升级。升级前请确保原面板运行并使用 --upgrade 参数。

首次登录使用 iwan0。可预先在 VPS 准备 root 所有、权限 0600 的 /etc/iwan-site.json，下面仅为字段示例。实际参数须由运营方提供，勿套用示例。不要在预设写入账号密码。

```json
{"server":"192.0.2.1","port":8000,"mtu":1400,"srlinks":100,"encrypt":1,"listen":"192.0.2.10","public":"203.0.113.10","listen_port":8388}
```

server、port、mtu、srlinks、encrypt 必需，srpassword 按需。仅有一张可用本地 IPv4 地址时可省略 listen。公网直连主机可省略 public，云 NAT 需填实际公网地址。账号密码仅交给本机面板和安装的派网核心。公开 [配置指南](https://github.com/Panabit-Software/SD-WAN/blob/main/README_CN.md) 需要对端和端口，当前固定版本附带的 Linux 说明另要求 SR 路径标签。尚无已验证的账号查线路接口。

无预设时按提示首次输入入口参数，或在入口 IP 处回车暂不登录。后续执行 sudo /usr/local/sbin/iwan-login 。已存在的 iwan0 沿用原配置，需要换账号请先停止线路。账号保存后会启动两个服务，检测到服务活动和接口 IPv4 后设置开机启动。此检测不能代替真实认证和转发测试。超时后可能仍在重试，停止可用 sudo systemctl stop iwan-proxy@iwan0 iwan-tunnel@iwan0 。登录失败不会恢复旧账号。密码明文保存在 root 专用配置内。不要把配置或订阅提交到公开仓库。

## 一条专线多落地

Beta 1 用户先加密备份 /etc/iwan-gateway，再用新版脚本执行 sudo bash iwan-install.sh --upgrade 。升级会更新管理程序与服务单元，重启管理服务并检查本机 API，失败尝试还原程序文件。无需重建线路，升级后刷新页面。启用多落地后回退旧版前应先恢复旧版配置备份。

1. 停止线路，展开「落地池」并点「设置默认落地」。原有单落地会继续作为默认出口。通过「订阅名称」命名默认落地。
2. 点「添加落地」增加同一专线的其他出口。最多 16 个，含默认落地。支持 SS AEAD、Trojan TLS 和 VLESS TLS 的基础传输。每个落地都经该专线，不能跨隧道。手机不需要落地凭据。
3. 点「业务分流 → 编辑分流」设置主端口。优先匹配 YouTube、Netflix、Telegram、GitHub 等已指定的单项域名，然后匹配游戏、流媒体、AI 服务，接着匹配其余 UDP。未匹配流量走默认落地。域名不可识别或直接使用 IP 时可能无法命中域名规则。选择专线直出仍受派网后台策略约束。固定出口故障时没有自动绕行。
4. 两个以上落地可选「所有落地 · 延迟优选」。仅在有业务启用时生成 sing-box URLTest，按 3 分钟间隔和 50 ms 容差配置，访问 https://www.gstatic.com/generate_204 ，加入或移除落地会改变候选集。此项不保证 UDP 质量或故障恢复时限。游戏需要稳定出口时建议明确指定节点。
5. 如需手机直接选择某个落地，点该落地的「固定端口」，填写不重复的独立端口，预先限制防火墙来源。该端口绕过主端口分流，仅使用此落地。更换代理密码会轮换所有入口密码。重启线路后刷新 Stash 或 Mihomo 业务分流订阅，查看「固定落地」及各业务策略组。其他九种格式继续用主节点，仍受 VPS 分流影响。
6. 删除落地前先解除显式分流引用。若移除后仅剩一个落地，需先关闭优选。删除会一起移除对应固定入口。更换附加落地保留业务指向与端口。切回派网选路前先移除所有附加落地，切回将清除主端口分流与附加端口。

验证中使用两个回环 Shadowsocks 落地的不同源 IP 确认 HTTP 域名与 UDP 分流。只在测试配置放行回环地址。未实测海外服务、真实专线及手机应用。

## 运行前
需要 Python 3.10+、iproute2、curl、systemd、/dev/net/tun，以及安装在 /usr/local/bin/sing-box 的 sing-box（本地配置校验使用 1.12.12 及工程固定提交）。请从 https://sing-box.sagernet.org/installation/ 获取。请保留 VPS 控制台和 SSH 恢复入口，先备份现有网络配置。未授权时不要代他人转发流量。

在本目录运行下列命令。安装脚本从 https://download.panabit.com:9443/ecool.php 对应的派网下载中心获取 20261009 版 Linux 包并校验固定 SHA-256。也可传入已下载包的绝对路径。派网程序由厂商提供，需自行确认许可。脚本不会设置全局路由、开放防火墙或启动服务。
```bash
sudo bash install.sh
sudo python3 -I gateway.py --binary /usr/local/bin/sing-box init --public 203.0.113.10 --listen 10.0.0.10 --count 1
```
把 203.0.113.10 替换为手机可达公网 IP，把 10.0.0.10 替换成 VPS 本地接收连接的网卡 IP，云 NAT 下两者可能不同。不指定 --listen 时仅监听回环。先在防火墙限制授权来源，再放行选择的 TCP/UDP 端口。确认网关能向派网服务器发起 UDP。不要开放管理端口或无认证 SOCKS。

每条线路输入服务器 IP、UDP 端口、用户名、密码、对端 MTU、srlinks、加密选项及独立 SS 监听端口，按服务商要求配置 SR 密钥。参考官方包内《SD-WAN Linux客户端使用说明》。输出目录 /etc/iwan-gateway 为 0700，文件 0600。密码明文存储于服务器，仅限 root。不会覆盖已有目录。多通道需运营方允许同时登录，不保证同一账号可并发。生成后启用：
```bash
sudo systemctl start iwan-tunnel@iwan0
sudo python3 -I gateway.py status iwan0
ip -4 route get 1.1.1.1 oif iwan0
sudo systemctl start iwan-proxy@iwan0
sudo systemctl status iwan-tunnel@iwan0 iwan-proxy@iwan0
```
检查接口分配及到目标的路由。若路由缺失，请按服务商和 VPS 的地址规划为绑定到 iwan0 的流量配置专用路由，勿直接改 VPS 默认路由。若运营方只允许内网或专用落地，不能假设可直出公网。模板默认拒绝私网目标和部分云元数据地址，并通过 iwan0 使用 Cloudflare DoH。需在系统防火墙另行限制管理及元数据网段。

## 手机接入
如使用 Stash，可通过可信的加密传输把 /etc/iwan-gateway/Stash.yaml 保存到 iPhone 并导入 Stash，不能上传到公开仓库或在线转换网站。每条线路用独立随机 SS 密码。使用手动选路。线路从 iwan0 起逐条编号，为每条线路分别启动两个实例。

监控每两秒检查接口 UP、点对点标志及 IPv4 地址，失去条件会停止对应的代理进程，恢复则重启。它不探测黑洞故障，不能替代防火墙断线保护。隧道进程异常退出由 systemd 尝试重启，若官方程序自行后台化需按实际进程模型调整服务类型。没有已验证的 IPv6-only 隧道部署。未实现手机端 DNS 防泄漏保证。测试出口 IP、TCP、UDP、DNS 与断线行为，确认无普通公网回落后再启用开机启动。
```bash
sudo systemctl enable iwan-tunnel@iwan0 iwan-proxy@iwan0
# 停止并取消开机启动
sudo systemctl disable --now iwan-proxy@iwan0 iwan-tunnel@iwan0
```
测试依赖 PyYAML，运行 SING_BOX=/usr/local/bin/sing-box python3 test_gateway.py。故障恢复测试替换接口状态和子进程，不是实际掉线测试。

## 中文面板与多客户端订阅

如果已有按旧版 gateway.py 生成的配置，先做加密离线备份。旧版节点从本工具生成的 Stash.yaml 读取，首次修改后 nodes.json 成为主清单。不要手改受管文件或让多个面板同时管理同一目录。编辑会使用当前模板重建该线路的 sing-box 配置，自定义修改会被覆盖。更改、删除或重置节点密码前停掉对应的两个服务。删除前还要先取消开机启动。

首次安装先执行上面的 install.sh，然后使用面板新增线路即可，不需再执行 init。也可在安装面板前用 init 初始化。安装面板要求系统使用 /usr/local/bin/sing-box，派网程序安装于 /usr/local/lib/iwan-gateway/sdwand。面板服务以 root 运行以管理服务和受限配置，不得暴露在公网。
```bash
sudo bash install-panel.sh
sudo systemctl enable --now iwan-panel
sudo cat /etc/iwan-gateway/admin.key
```
在自己电脑上运行以下命令（替换地址），保持会话开启。打开 http://127.0.0.1:18770 ，输入密钥。该密钥仅用于管理，不填入客户端或第三方网站。
```bash
ssh -N -L 127.0.0.1:18770:127.0.0.1:18770 user@your-vps
```
界面显示网卡累计字节和服务状态，不声称线路已通过真实健康检查。状态每 15 秒刷新。编辑时留空的用户名和密码将沿用原值。若要清除 SR 密钥，请停止、删除并重新添加。文件更新有回滚记录，发生普通写入异常时尝试恢复；不提供硬件故障、并发手改或系统断电的完整事务保证。

### 选择导出类型
同一批 AES-256-GCM Shadowsocks 代理可从面板下载不同格式。订阅内容为敏感数据，Base64 不加密。服务没有把专用 iWAN 账号转换成其他协议，派网隧道由 VPS 负责。
| 格式 | 使用方式 |
|---|---|
| stash / mihomo | 在 Stash 或 Mihomo 系客户端导入完整 YAML，含策略组与兜底规则 |
| stashrules / mihomorules | 可选业务分流配置，含节点别名、国内直连、游戏、流媒体和 AI 策略组 |
| provider | 在支持 proxy-providers 的主配置中作为节点集使用 |
| singbox | sing-box 1.12.12 格式的 TUN、选择器与 Cloudflare DoH 配置，需对应系统 VPN 权限 |
| outbounds | 仅含 outbounds，适合合并到现有 JSON |
| base64 | 将订阅地址交给支持 Base64 SS 列表的客户端，例如 Shadowrocket、v2rayN 或 v2rayNG 的兼容版本 |
| links | 每行一条 ss:// SIP002 链接，供剪贴板导入 |
| surge | Surge 配置文件，含手动选择和 FINAL |
| qx | Quantumult X 的远程节点资源，不是完整配置 |

仅 sing-box 和 Mihomo 做过核心配置检查。其他客户端应按目标版本试导入，不能保证 UDP、规则或分组通用。通用订阅共用线路密码，独立密钥和额度需改用个人入口。单次导出示例（新安装的版本）：
```bash
sudo python3 -I gateway.py export links /root/links.txt
```

### 可选 HTTPS 订阅
默认只有回环地址，未配置域名时直接使用文件，无需开放端口。自动更新需要指向本机的独立域名、HTTPS 证书和反向代理，仅将 /sub/ 路径转发到 127.0.0.1:18771。不要将管理端 18770 反代。以 Caddy 为例，替换占位域名，并避免代理、CDN 和访问日志记录带密钥的 URL。
```
sub.example.com {
    @subscription path /sub/*
    handle @subscription {
        reverse_proxy 127.0.0.1:18771
    }
    handle {
        respond 404
    }
}
```
在面板填写 https://sub.example.com 后复制订阅地址，粘贴进支持该格式的客户端。不经外部转换站。每种格式对应单独的随机密钥派生路径，可一次撤销全部链接。旧节点密码仍有效，若泄露需同时重置各线路代理密码。服务端不主动推送，客户端按自己的更新计划拉取。管理端和订阅端监听不同端口但共享同一进程。尚未进行生产安全审计。

## 派网后台选路与追加落地

先核实入口对应的是后台「iWAN 服务」。另一端「iWAN 客户端」的对端地址、管理端口、NAT 策略序号和分线标识都不能直接当作 Linux 的 SR 路径标签。当前官方 Linux 包要求 srlinks 为 1–65535。请使用与服务端匹配的拨号参数。已建线路停止后可点「设置 → 更换账号」只更新专线用户名和密码，保存不代表认证通过。更换账号会沿用原客户端节点密码，若使用人变更应另行轮换节点密码并更新订阅。

- 默认「由派网选路」将流量交给指定 iWAN 接口。后台已有 NAT 或下游隧道时先用此模式。面板显示的隧道 IPv4 可用于核对源地址范围，还需核对入接口、实际命中策略、下一跳和回程。接口就绪不证明业务连通。
- 如需附加代理，停止该线路，选择「落地池 → 设置默认落地」，填写公网 IP 和端口。支持 Shadowsocks AEAD、Trojan TLS、VLESS TLS 基本传输。TLS 需填写与证书匹配的域名。保存后重新启动。节点订阅不变。解析仍使用专线上的加密 DNS，未经过附加落地。请确保后台也能访问解析服务。
- 每条线路可配置一个默认落地及最多 15 个附加落地。选择「由派网选路」会清除本机落地配置。落地凭据仅存于受限的本机核心配置及写入期间的回滚文件。不要把本机其他地址或指回网关的服务用作落地。
- 旧面板升级可执行 sudo systemctl stop iwan-panel 然后 sudo bash install-panel.sh 和 sudo systemctl start iwan-panel。升级不改写已有线路文件。

验证命令为 SING_BOX=/usr/local/bin/sing-box python3 -B -m unittest 。测试需要 PyYAML。test_chain.py 在回环上启动三个核心进程，仅测试用配置允许私网目标并绑定 lo，验证 SS 两跳 TCP/UDP 往返及关闭落地后目标收不到新请求。未验证真实派网、海外落地或手机客户端。

## 同一隧道同时提供专线直出与链式节点

1. 在停止的线路上配置落地。主端口经专线再连接落地。要同时保留不经本机落地的节点，点「直出端口」，填写另一个未使用的端口。默认不开启。附加端口使用独立随机密码，监听地址与主端口相同。请先按授权范围设置防火墙，再放行相应 TCP、UDP 端口，启动并测试线路。
2. 点「订阅名称」填写实际线路和落地名称。无需停机。名称会附带接口名以区分同名线路。更换落地会清空落地名称，切回派网选路还会关闭附加入口。更换代理密码会同时轮换两个端口的密码。
3. 「客户端与订阅」中选择「Stash · 业务分流」或「Mihomo · 业务分流」下载或复制订阅链接。也可执行 sudo python3 -I gateway.py export stashrules /root/mobile.yaml 。仅向有权使用全部导出节点的人分发。原有九种格式及默认 Stash.yaml 不包含附加端口，维持主端口和原规则。
4. 导入后核对手机策略。「专线直出」只跳过 Linux 追加的落地，仍使用派网接口和后台路由。「链式代理」仅列已设落地的主端口。没有相应节点时省略该组。跨线策略使用手动选择。必须经落地时请明确选「链式代理」并检查各业务组。

业务配置按内置域名后缀优先匹配游戏、流媒体和 AI，游戏默认固定首个主节点，其余两个组跟随出口。之后 .cn 和 GeoIP CN 走国内网络组，默认从手机直连，余下走出口。请确认客户端的 GeoIP 数据可用。域名覆盖有限，含部分商店和下载域名，无法识别所有游戏 IP 或 UDP 会话。订阅更新或改名后应检查客户端保存的选择。

回环测试额外验证了主端口落地停止时，单独授权的直出端口仍可双向收发 TCP 和 UDP。未验证真实 iWAN 登录、手机策略命中和实际公网出口。

### 浏览器回归

在独立 Linux 测试环境预留本机 18770 端口。安装 PyYAML、cryptography、Playwright 和 Chromium。运行 `SING_BOX=/path/to/sing-box CHROMIUM=/path/to/chromium python3 -B smoke_ui.py`。使用带 with_clash_api 的核心。脚本使用临时目录和停用的虚构线路，不拨号。可以用 SHOTS 指定截图目录，设置 MIHOMO 和 GEO_DIR 额外调用 Mihomo 校验下载的配置。
