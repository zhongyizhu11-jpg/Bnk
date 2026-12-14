# 网关部署验证包

供自有、获授权的 Linux 主机验证。没有另外的版本号，来源提交见 SOURCE_COMMIT。下载时使用同一提交内的文件。[安装手册](../../apps/linux/README.md) · [测试范围](../../docs/gateway/README.md)

首次接入需要官方 iwan.conf 或派网入口参数。没有预设时无法仅用账号密码获取线路。仅在自己的 VPS 终端输入凭据。

```bash
sha256sum -c SHA256SUMS
bash iwan-install.sh --check
```

校验后新机用 `sudo bash iwan-install.sh`。已安装主机请先备份，再用 `sudo bash iwan-install.sh --upgrade`。控制面板只监听本机，远程管理请用 SSH 转发。真实派网接入、手机和游戏尚待现场验收。
