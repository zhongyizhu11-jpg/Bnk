#!/usr/bin/env bash
set -euo pipefail
run=()
if [ "$(id -u)" -ne 0 ]; then run=(sudo); fi
if ! "${run[@]}" apt-get check; then
  printf '%s\n' 'APT 依赖检查失败，Bnk 尚未安装。先预览修复：sudo apt-get -s --fix-broken --no-remove install' >&2
  exit 1
fi
command -v curl >/dev/null || { echo '缺少 curl，请先安装 curl。' >&2; exit 1; }
mode=${1:---no-login}
case "$mode" in --no-login|--upgrade) ;; *) echo "用法：bash bnk-install.sh [--upgrade]" >&2; exit 2 ;; esac
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
curl -fsSL --retry 3 https://github.com/zhongyizhu11-jpg/Bnk/releases/download/linux-v0.4.1/iwan-install.sh -o iwan-install.sh
printf '%s  %s\n' '1f478ca1e95beeacb4012067dad3a5c9ba8842c400f78b165373b9cee2b36391' iwan-install.sh | sha256sum -c -
if ! "${run[@]}" bash iwan-install.sh "$mode"; then
  echo '安装未完成，请查看上方第一条错误。' >&2
  exit 1
fi
if ! systemctl is-active --quiet iwan-panel || ! curl -fsS --retry 4 --retry-connrefused --max-time 5 http://127.0.0.1:18770/ -o /dev/null || ! "${run[@]}" test -s /etc/iwan-gateway/admin.key; then
  echo '面板尚未就绪，请在 VPS 执行：systemctl status iwan-panel --no-pager' >&2
  exit 1
fi
printf '\n%s\n' 'Bnk 安装完成，管理面板已就绪。' '在 VPS 查看登录密钥：sudo cat /etc/iwan-gateway/admin.key（root 可省略 sudo）' '在电脑终端开启转发：ssh -N -L 127.0.0.1:18770:127.0.0.1:18770 用户名@VPS公网IP' '在手机 SSH 客户端配置本地端口转发：本地 18770 → VPS 127.0.0.1:18770' '保持 SSH 转发，在同一设备打开 http://127.0.0.1:18770，输入管理密钥后点「添加线路」。'
