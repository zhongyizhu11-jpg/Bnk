#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
umask 077
[[ $EUID == 0 && -x /usr/local/lib/iwan-gateway/sdwand && -x /usr/local/bin/sing-box ]] || { echo "请先安装 Linux 网关及 sing-box，再以 root 运行"; exit 1; }
[[ ! -L /etc/iwan-gateway ]] || exit 1
if [[ ! -d /etc/iwan-gateway ]]; then
  install -d -o root -g root -m 700 /etc/iwan-gateway
fi
[[ "$(stat -c %u:%a /etc/iwan-gateway)" == 0:700 ]] || { echo "请检查 /etc/iwan-gateway 属主和权限"; exit 1; }
if systemctl is-active --quiet iwan-panel; then
  echo "升级前请先停止管理面板，不影响现有隧道"
  exit 1
fi
install -m 755 gateway.py /usr/local/lib/iwan-gateway/gateway.py
install -m 644 landing.py policytools.py relay.py adminops.py panel.py panel.html subscriptions.py /usr/local/lib/iwan-gateway/
install -m 700 ops.py /usr/local/lib/iwan-gateway/ops.py
install -m 700 login.py /usr/local/lib/iwan-gateway/login.py
install -d -m 755 /usr/local/sbin
if [[ ! -e /usr/local/sbin/iwan-login ]]; then ln -s /usr/local/lib/iwan-gateway/login.py /usr/local/sbin/iwan-login; fi
install -m 644 iwan-proxy@.service iwan-maintenance.service iwan-maintenance.timer iwan-alerts.service iwan-alerts.timer iwan-user@.service iwan-panel.service /etc/systemd/system/
ln -sfn /usr/local/lib/iwan-gateway/ops.py /usr/local/sbin/iwan-ops
if command -v systemd-analyze > /dev/null; then systemd-analyze verify /etc/systemd/system/iwan-alerts.{service,timer}; fi
systemctl daemon-reload
echo "已安装。执行 systemctl start iwan-panel 启动本机管理端。"
