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
