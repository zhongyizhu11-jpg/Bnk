#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
umask 077
[[ $EUID == 0 ]] || { echo "请以 root 运行"; exit 1; }
[[ -e /dev/net/tun && -d /run/systemd/system ]] || { echo "需要 /dev/net/tun 和 systemd"; exit 1; }
for tool in python3 ip systemctl curl; do command -v "$tool" >/dev/null; done
[[ -x /usr/local/bin/sing-box ]] || { echo "请先安装 sing-box 到 /usr/local/bin/sing-box"; exit 1; }
for file in /usr/local/lib/iwan-gateway /etc/systemd/system/iwan-{tunnel,proxy}@.service; do
    [[ ! -e "$file" ]] || { echo "拒绝覆盖 $file"; exit 1; }
done
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
if [[ $# -eq 1 ]]; then
    zipfile=$1
else
    zipfile="$tmp/client.zip"
    curl --proto '=https' --proto-redir '=https' -fsSL --max-time 90 --max-filesize 2000000 \
        'https://download.panabit.com:9443/json/index.php?r=ecool&action=download&file_md5=a63885d259281cec694eb01e477e319a' -o "$zipfile"
fi
python3 -I gateway.py extract "$zipfile" "$tmp/sdwand"
install -d -m 755 /usr/local/lib/iwan-gateway
install -m 700 "$tmp/sdwand" /usr/local/lib/iwan-gateway/sdwand
install -m 755 gateway.py /usr/local/lib/iwan-gateway/gateway.py
install -m 644 subscriptions.py /usr/local/lib/iwan-gateway/
install -m 644 iwan-*@.service /etc/systemd/system/
systemctl daemon-reload
echo "已安装。未写入账号、开启端口、改动路由或启动服务。"
