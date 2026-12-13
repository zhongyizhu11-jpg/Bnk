此工具不含客户端，未在 macOS 上实际导出。需要 Mac、Xcode 16、Python 3、已注册的测试设备和支持 Network Extensions 的 Apple 开发团队。先在 Xcode 为主程序和 Packet Tunnel 扩展配置同一团队、独立 Bundle ID、自动签名及 Packet Tunnel 权限，准备本地证书和描述文件。脚本不自动注册设备或申请权限。
在工程目录运行以下命令，替换工程名、共享 Scheme、团队 ID 和设备 UDID。
```
BUNDLE_BASE=com.example.myapp python3 Signing/export.py iWAN.xcodeproj iWAN ABCDEFGHIJ DEVICE_UDID
```
也支持 xcworkspace。输出 iWAN-development.ipa 用于开发设备，可通过 Xcode 的 Devices and Simulators 安装。按系统提示开启开发者模式。校验通过仍需实机测试安装、启动与隧道。证书私钥和账号密码留在本机。
