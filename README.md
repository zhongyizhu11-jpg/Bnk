# iWAN 网关与移动客户端

[最新 Linux 安装包](https://github.com/zhongyizhu11-jpg/Bnk/releases/latest) · [验证记录与面板截图](docs/gateway/README.md) · [Linux 管理手册](apps/linux/README.md) · [Android ARM64 和 x86_64](apps/android/README.md) · [iOS 本地签名](Signing/README.md)

## Linux VPS 一键安装

在 VPS 的 SSH 终端复制执行这一行：

```bash
curl -fsSLo bnk-public.sh https://raw.githubusercontent.com/zhongyizhu11-jpg/Bnk/main/install-public.sh && bash bnk-public.sh
```

安装完成后，终端会显示后台地址和管理密钥。用 Safari 打开：

```text
https://你的VPS公网IP:8443/
```

输入管理密钥，点击「添加线路」。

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

当前主分支供部署验证，真实派网认证、手机实机、跨网恢复、游戏表现及端到端 DNS 防泄漏仍需在实际部署环境中验证。

# iWAN Mobile 研究工程

基于 https://github.com/SagerNet/sing-box-for-apple 提交 00bfe02b2529275b349a2e74f8fff9e672ecfb81 修改，遵守原 GPL-3.0-or-later，见 LICENSE。Frameworks/Runestone 来自 https://github.com/nekohasekai/Runestone 提交 baeb3cbf8332d26b4f7b4c175a01f288ebbf3e7f，保留原许可。保留原上游 README 和各平台目录。本项目与派网无官方关联。

## 范围

新建本地空白配置时启用双跳。仅接受两台支持 AES-128-GCM 的 Shadowsocks 节点的 IP、端口、密码。配置在共享目录以明文 JSON 存放。TUN 双栈、DNS 劫持、Cloudflare DoH/DoT 经落地转发，默认不直连局域网。沿用上游 VPN 扩展、订阅和本地化。未实现派网认证、六算法自动调度、游戏优化或完整中文覆盖。未验证真实 DNS 防泄漏、真机连接或签名。

## Mac 构建

使用新版完整 Xcode、Go、Python 3、make。为 SFI 及嵌入扩展准备 Apple 开发签名、注册设备、App Groups、iCloud 和 Network Extensions 等工程声明的能力。选择自己唯一的反向域名标识。仅在本地终端设置 TEAM_ID、DEVICE_UDID 和 BUNDLE_BASE 三个环境变量并执行 ./build-ios.sh。脚本从 SagerNet 下载指定提交、安装 Go 构建工具、编译 Libbox，再尝试归档及开发签名导出。已有 Libbox.xcframework 时跳过构建核心。上游 Apple 与核心提交兼容性、依赖和签名流程未在 Mac 验证。不会自动申请证书。不要使用上游发布或上传命令。

## 检查

python3 verify_config.py /path/to/sing-box 读取 Swift 内嵌模板，由 Python 补入测试节点及选项后执行 check。Linux 1.12.12 四组通过。这不执行 Swift 代码，也不能验证移动核心版本。本仓库不含独立实验室测试包。

## GitHub Actions

首次获取请运行 git clone --recursive https://github.com/zhongyizhu11-jpg/Bnk.git。检查工作流在 macOS 上编译未签名的 iPhone 应用并检查扩展。构建通过仅表示编译成功。签名导出在本地进行，不要提交证书、设备信息或订阅。
