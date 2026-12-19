#!/usr/bin/env bash
set -euo pipefail
umask 077

fail() { printf '%s\n' "$*" >&2; exit 1; }
[[ $# -le 1 ]] || fail '用法：bash bnk-public.sh [VPS公网IPv4]'
is_public_ipv4() {
    python3 -c 'import ipaddress,sys
try:
    a=ipaddress.IPv4Address(sys.argv[1])
except ValueError:
    sys.exit(1)
sys.exit(not (a.is_global and not a.is_multicast))' "$1"
}
ip=${1-}
if (( $# == 0 )); then
    read -r _ _ ip _ <<< "${SSH_CONNECTION-}"
    if ! is_public_ipv4 "$ip"; then
        ip=$(curl -4 --noproxy '*' -fsS --max-time 8 https://api.ipify.org) ||
            fail '无法自动确定公网 IPv4。可手动执行：bash bnk-public.sh VPS公网IPv4'
    fi
fi
is_public_ipv4 "$ip" || fail '无法确认有效的公网 IPv4'
[[ $EUID == 0 ]] || exec sudo bash "$0" "$ip"
apt-get check || fail 'APT 依赖异常，请修复后重试'
port=8443
site=/etc/nginx/conf.d/bnk-public.conf
state=/etc/bnk-public
webroot=/var/www/bnk-acme
base=https://raw.githubusercontent.com/zhongyizhu11-jpg/Bnk/a9c5c2d90d13554d4550697b8a1a56b5332f840f

exec 9>/run/lock/bnk-public.lock
flock -n 9 || fail '已有公网入口配置任务正在运行'
if [[ -e $site ]]; then
    grep -Fqx "# Bnk public dashboard $ip:$port" "$site" || fail '已有其他 Bnk 公网配置，请先核对现有配置'
else
    [[ -z $(ss -H -ltn 'sport = :8443') ]] || fail '8443 已被占用，请先核对监听服务'
fi
if [[ -n $(ss -H -ltn 'sport = :80') ]] && ! systemctl is-active --quiet nginx; then
    fail '80 已被其他服务占用，无法建立公网 IP 证书验证入口'
fi

if ! systemctl is-active --quiet iwan-panel; then
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    curl -fsSL --retry 3 "$base/install.sh" -o "$work/install.sh"
    bash "$work/install.sh"
    rm -rf "$work"
    trap - EXIT
fi
[[ -s /etc/iwan-gateway/admin.key ]] || fail '面板管理密钥缺失'
(( $(tr -d '\r\n' </etc/iwan-gateway/admin.key | wc -c) >= 32 )) || fail '管理密钥过短，请先使用安全的随机密钥'
curl -fsS --retry 4 --retry-connrefused --max-time 5 http://127.0.0.1:18770/ -o /dev/null || fail 'Bnk 本机面板尚未就绪'

apt-get update -qq
apt-get install -y --no-install-recommends nginx python3-venv ca-certificates
install -d -m 0700 "$state"
install -d -m 0755 "$webroot/.well-known/acme-challenge"
if [[ ! -x $state/venv/bin/certbot ]]; then
    python3 -m venv "$state/venv"
    "$state/venv/bin/pip" install --disable-pip-version-check 'certbot==5.4.0'
fi
certbot=("$state/venv/bin/certbot" --config-dir "$state/certs" --work-dir "$state/work" --logs-dir "$state/logs")
cert="$state/certs/live/$ip"
render() {
    printf '# Bnk public dashboard %s:%s\n' "$ip" "$port"
    cat <<NGINX
server {
    listen 80;
    server_name $ip;
    location ^~ /.well-known/acme-challenge/ {
        root $webroot;
        default_type text/plain;
    }
    location / { return 404; }
}
NGINX
    if [[ $1 == https ]]; then
        cat <<NGINX
limit_req_zone \$binary_remote_addr zone=bnk_admin:1m rate=30r/m;
server {
    listen $port ssl;
    server_name $ip;
    ssl_certificate $cert/fullchain.pem;
    ssl_certificate_key $cert/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    limit_req_status 429;
    location / {
        limit_req zone=bnk_admin burst=30 nodelay;
        proxy_pass http://127.0.0.1:18770;
        proxy_set_header Host 127.0.0.1:18770;
    }
}
NGINX
    fi
}
backup=$(mktemp)
changed=0
was_active=0
if systemctl is-active --quiet nginx; then was_active=1; fi
apply_nginx() {
    nginx -t
    if systemctl is-active --quiet nginx; then systemctl reload nginx; else systemctl start nginx; fi
}
[[ ! -f $site ]] || cp "$site" "$backup"
cleanup() {
    status=$?
    if (( status != 0 && changed )); then
        if [[ -s $backup ]]; then install -m 0644 "$backup" "$site"; else rm -f "$site"; fi
        if (( was_active )); then nginx -t && systemctl reload nginx || true; else systemctl stop nginx || true; fi
    fi
    rm -f "$backup"
}
trap cleanup EXIT
changed=1
if [[ ! -s $cert/fullchain.pem || ! -s $cert/privkey.pem ]]; then
    render http > "$site"
    apply_nginx
    if ! "${certbot[@]}" certonly --non-interactive --agree-tos --register-unsafely-without-email --preferred-profile shortlived --cert-name "$ip" --webroot -w "$webroot" --ip-address "$ip"; then
        fail 'IP 证书签发失败，请确认公网 TCP 80 能到达这台 VPS'
    fi
fi
render https > "$site"
apply_nginx
url="https://$ip:$port"
opts=(--noproxy '*' --connect-to "$ip:$port:127.0.0.1:$port" --max-time 8)
curl -fsS --retry 3 --retry-connrefused "${opts[@]}" "$url/" | grep -F '登录网关' >/dev/null
code=$(curl -sS "${opts[@]}" -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -d '{}' "$url/api/state")
[[ $code == 401 ]] || fail '后台鉴权验证失败'
cat >/etc/systemd/system/bnk-public-renew.service <<UNIT
[Unit]
Description=Renew Bnk public IP HTTPS certificate
[Service]
Type=oneshot
ExecStart=$state/venv/bin/certbot renew --quiet --config-dir $state/certs --work-dir $state/work --logs-dir $state/logs --deploy-hook "systemctl reload nginx"
UNIT
cat >/etc/systemd/system/bnk-public-renew.timer <<'UNIT'
[Unit]
Description=Check Bnk public IP HTTPS certificate renewal
[Timer]
OnCalendar=*-*-* 03,15:00:00
RandomizedDelaySec=30m
Persistent=true
[Install]
WantedBy=timers.target
UNIT
systemctl daemon-reload
systemctl enable nginx
systemctl enable --now bnk-public-renew.timer
changed=0
printf '\nSafari 后台地址：%s/\n' "$url"
if [[ -t 1 ]]; then
    printf '管理密钥：\n%s\n' "$(cat /etc/iwan-gateway/admin.key)"
    printf '%s\n' '请妥善保管管理密钥，分享截图前遮住这一行。'
else
    printf '%s\n' '查看管理密钥：cat /etc/iwan-gateway/admin.key'
fi
printf '%s\n' '登录后点「添加线路」。云安全组或主机防火墙须放行 TCP 80 和 8443，18770 保持仅本机。'
