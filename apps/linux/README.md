# Linux 网关开发版
适用于支持 systemd（建议 252 以上）、glibc、TUN 的 x86-64 或 ARM64 VPS，建议 Debian 12。使用派网授权隧道的前提是服务商允许云机及相应流量转发。未在真实派网账号或 Stash 真机测试。请先用单条线路。无面板、无自动获取线路列表、无 SSO。仅有 Windows 客户端的登录密码和线路名称时，请向运营方确认 Linux 拨号参数是否相同。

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
仅通过可信的加密传输把 /etc/iwan-gateway/Stash.yaml 保存到 iPhone 并导入 Stash，不能上传到公开仓库或在线转换网站。每条线路用独立随机 SS 密码。默认手动选路，多线另提供延迟优选、故障转移和一致性哈希策略。测速目标 www.gstatic.com/generate_204，非游戏 UDP 延迟。线路从 iwan0 起逐条编号，为每条线路分别启动两个实例。

监控每两秒检查接口 UP、点对点标志及 IPv4 地址，失去条件会停止对应的代理进程，恢复则重启。它不探测黑洞故障，不能替代防火墙断线保护。隧道进程异常退出由 systemd 尝试重启，若官方程序自行后台化需按实际进程模型调整服务类型。没有已验证的 IPv6-only 隧道部署。未实现手机端 DNS 防泄漏保证。测试出口 IP、TCP、UDP、DNS 与断线行为，确认无普通公网回落后再启用开机启动。
```bash
sudo systemctl enable iwan-tunnel@iwan0 iwan-proxy@iwan0
# 停止并取消开机启动
sudo systemctl disable --now iwan-proxy@iwan0 iwan-tunnel@iwan0
```
测试依赖 PyYAML，运行 SING_BOX=/usr/local/bin/sing-box python3 test_gateway.py。故障恢复测试替换接口状态和子进程，不是实际掉线测试。
