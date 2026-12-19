# iWAN Mobile 安卓网关版

基于 [SFA 7dbe9f8](https://github.com/SagerNet/sing-box-for-android/tree/7dbe9f8fb0814182c071e1f2039a3842f85250c4) 和 [sing-box 1.12.12](https://github.com/SagerNet/sing-box/tree/54ed58499d7063136ed52dabf87d179d252425d0)，沿用 GPL-3.0-or-later，原作者 nekohasekai 等。与派网及上游无官方关联。本目录是完整修改层，2026-12-13 增加 Linux 网关 SS 链接导入，独立包名和名称，禁止系统备份和新建页面截屏。

在安卓 arm64 或 x86_64 设备上从「配置 → 新建配置」粘贴本项目网关的单条 SS 链接或可信 HTTPS sing-box 完整配置订阅。单条链接将生成本地双栈 TUN、DoH、DNS 接管和唯一网关出站。远程配置由订阅方控制，请仅使用可信来源。配置保存在应用私有目录，未额外加密。首次连接需同意 Android VPN 授权。实际派网拨号在 VPS 上完成。

编译步骤和固定源码版本见 .github/workflows/android.yml。将两个上游项目放入工作目录，构建 libbox.aar 后在干净的 SFA 目录执行本仓库的 prepare.py，再构建 assembleOtherRelease。CI 输出未签名 APK。使用 Android SDK apksigner 在可信电脑本地签名和 verify，密钥不要提交至仓库。

### APK 校验与覆盖安装

CI 构建包包含 ARM64 和 x86_64 原生库以及 `SHA256SUMS`。先校验未签名包，再在本机用原发行密钥签名并执行 `apksigner verify --print-certs`。已有安装的签名指纹需与新 APK 一致，才能覆盖升级。签名私钥留在本机。历史 Beta 6 已签名测试包继续可从对应发布页获取。
