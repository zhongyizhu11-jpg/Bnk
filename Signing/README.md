# iWAN Mobile 本地开发签名

此工具内置 Bnk 9c41262 和 1c82204 的校验摘要。对更新的构建，从对应的可信发布或构建记录取得 IPA 的 SHA-256，将 `--sha256 <摘要>` 加到检查与签名命令。仍会校验应用和七个目标的布局。下载原始 iWAN-9c41262-unsigned.ipa 与 Signing 目录，使用 macOS、Python 3 和 Xcode 命令行工具。签名过程无需将证书或私钥上传至 GitHub。普通自建证书无法授权 iPhone 上的 Packet Tunnel。先核对原包摘要和七个目标。

```bash
python3 Signing/resign.py iWAN-9c41262-unsigned.ipa --check
security find-identity -v -p codesigning
```

在 Mac 钥匙串保留 Apple Development 身份及私钥。使用同一团队和已登记 iPhone 的开发描述文件。主程序标识以 com.example.iwan 为例，替换为团队实际的 App ID。每项均须显式注册并加入 group.com.example.iwan。描述文件放在仓库外，同下表标识加 .mobileprovision 后缀命名。

|标识|附加能力|
|---|---|
|com.example.iwan|Packet Tunnel、iCloud Documents|
|com.example.iwan.extension|Packet Tunnel，授权时附加 Wi-Fi 信息和组播|
|com.example.iwan.intents|iCloud Documents|
|com.example.iwan.widget|无|
|com.example.iwan.action|无|
|com.example.iwan.share|无|
|com.example.iwan.fileprovider|无|

主程序和 Intents 共用 iCloud.com.example.iwan。没有组播或 Wi-Fi 授权时，依赖这些权限的功能受限。配置本机 shell 变量后运行以下命令。IDENTITY 为上面 security 输出的开发证书 40 位 SHA-1 指纹。

```bash
python3 Signing/resign.py iWAN-9c41262-unsigned.ipa --profiles "$HOME/iwan-profiles" \
  --base "$BUNDLE_BASE" --team "$TEAM_ID" --udid "$DEVICE_UDID" --identity "$IDENTITY"
```

输出 iWAN-development.ipa。使用 Xcode 的 Devices and Simulators 在对应设备安装，按系统要求开启开发者模式。脚本不自动申请权限、证书或注册设备。签名和描述文件校验不能代替真机验证。离线测试使用临时签名，运行结束会丢弃测试产物。未验证真实 Apple 身份签名及安装。

从源码重新归档时在完整仓库执行 bash build-ios.sh，使用本机 Xcode 自动签名设置。新构建的 IPA 使用与该产物一同生成的校验清单。
