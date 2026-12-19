#!/usr/bin/env bash
# Debian 12+ / Ubuntu 22.04+, fresh systemd host.
set -euo pipefail
umask 077
cd "$(dirname "$0")"
fail(){ echo "$*" >&2; exit 1; }
mode=${1:-install}
[[ $# -le 1 ]] || fail "每次只能选择一个安装选项；用 --help 查看说明"
case "$mode" in
  --help|-h)
    cat <<'HELP'
用法：bash iwan-install.sh [--check | --no-login | --upgrade]
  默认模式     安装完成后打开终端线路引导
  --no-login   安装或启动本机面板，稍后配置线路，无需交互式终端
  --check      校验内置调度核心和下载依赖，不安装服务
  --upgrade    升级已安装网关，保留现有线路进程
HELP
    exit 0 ;;
  ''|install|--check|--no-login|--upgrade) ;;
  *) fail "未知选项：$mode；用 --help 查看说明" ;;
esac
case "$(uname -m)" in
 x86_64) arch=amd64; digest=7c103cb2f9a7dc54cb82962043596718ed27989a478d6405f0939a9b775f889f ;;
 aarch64) arch=arm64; digest=fbdafe76b417ef96abea90d450859db9eb97f411abdf9be7cd7204695892c8f7 ;;
 *) fail "仅支持 amd64 / arm64" ;;
esac
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fetch(){ curl --proto '=https' --proto-redir '=https' -fsSL --retry 2 --max-time 150 "$1" -o "$2"; }
stage_engine(){
  [[ -f engine.sha256 ]] || fail "请用 bash bundle.sh 生成含调度核心的安装包"
  sha256sum --strict -c engine.sha256
  install -m 755 "iwan-engine-$arch" "$tmp/engine"
}
install_engine(){
  local app=/usr/local/lib/iwan-gateway
  install -m 755 "$tmp/engine" "$app/iwan-engine.new"
  mv -f "$app/iwan-engine.new" "$app/iwan-engine"
}
if [[ $mode != --check ]]; then
  [[ $EUID == 0 ]] || fail "请在 VPS 上使用 sudo 运行"
  [[ -c /dev/net/tun && -d /run/systemd/system ]] || fail "需要 systemd 和 TUN"
  command -v flock >/dev/null || fail "缺少 util-linux 的 flock"
  exec 9>/run/lock/iwan-install.lock
  flock -n 9 || fail "已有网关安装或升级正在运行"
fi
if [[ $mode == --upgrade ]]; then
  app=/usr/local/lib/iwan-gateway
  [[ $EUID == 0 && -f "$app/login.py" && -f /etc/iwan-gateway/admin.key ]] || fail "需要已安装的网关和 root 权限"
  systemctl is-active --quiet iwan-panel || fail "请先确认原面板已启动"
  if ! /usr/bin/python3 -I -c 'import yaml,cryptography' 2>/dev/null || ! command -v qrencode >/dev/null || ! command -v ping >/dev/null; then
    umask 022
    apt-get update
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3-yaml python3-cryptography qrencode iputils-ping
    umask 077
  fi
  stage_engine
  backup="$tmp/backup"
  mkdir "$backup"
  files=(iwan-engine adminops.py panel.py subscriptions.py panel.html relay.py landing.py policytools.py ops.py gateway.py login.py)
  for f in "${files[@]}"; do if [[ -f "$app/$f" ]]; then cp -p "$app/$f" "$backup/"; fi; done
  units=(iwan-proxy@.service iwan-maintenance.service iwan-maintenance.timer iwan-alerts.service iwan-alerts.timer iwan-user@.service iwan-panel.service)
  for f in "${units[@]}"; do
    [[ ! -L /etc/systemd/system/$f ]] || fail "请先核对本机自定义单元 $f"
    if [[ -f /etc/systemd/system/$f ]]; then cp -p "/etc/systemd/system/$f" "$backup/"; fi
  done
  restore_files(){
    local dir=$1 item
    shift
    for item in "$@"; do
      if [[ -f "$backup/$item" ]]; then
        cp -p "$backup/$item" "$dir/$item.rollback"
        mv -f "$dir/$item.rollback" "$dir/$item"
      else
        rm -f "$dir/$item"
      fi
    done
  }
  rollback(){
    echo "升级失败，恢复原面板文件" >&2
    systemctl stop iwan-panel || true
    restore_files "$app" "${files[@]}"
    restore_files /etc/systemd/system "${units[@]}"
    systemctl daemon-reload
    systemctl start iwan-panel
  }
  on_upgrade_failure(){
    trap - EXIT
    rollback
    /usr/bin/python3 -IB -c 'import sys; sys.path.insert(0,"/usr/local/lib/iwan-gateway"); import login; login.state()' || fail "回滚后面板未恢复，请检查服务，备份仍在 $tmp"
    rm -rf "$tmp"
    exit 1
  }
  trap on_upgrade_failure EXIT
  systemctl stop iwan-panel
  install_engine
  bash install-panel.sh
  systemctl start iwan-panel
  /usr/bin/python3 -IB -c 'import sys; sys.path.insert(0,"/usr/local/lib/iwan-gateway"); import adminops; adminops.upgrade_check()'
  trap 'rm -rf "$tmp"' EXIT
  echo "面板升级完成。原线路未重启，请刷新管理页面。如从 Beta 3 或更早版本升级，请在维护窗口重启旧用户入口以停用旧版自动测速，并更新客户端订阅。"
  exit 0
fi
if [[ $mode != --check ]]; then
  [[ $mode == --no-login || -t 0 ]] || fail "请使用交互终端，或加 --no-login"
  if [[ -x /usr/local/sbin/iwan-login && -f /usr/local/lib/iwan-gateway/login.py ]]; then
    systemctl start iwan-panel
    if [[ $mode == --no-login ]]; then exit 0; fi
    /usr/local/sbin/iwan-login
    exit 0
  fi
  for p in /etc/iwan-gateway /usr/local/lib/iwan-gateway /usr/local/sbin/iwan-login /etc/systemd/system/iwan-{tunnel@,proxy@,panel}.service; do
    [[ ! -e $p && ! -L $p ]] || fail "发现已有安装 $p，已停止以保护原配置。请按 README 升级。"
  done
  command -v apt-get >/dev/null || fail "需要 Debian 或 Ubuntu"
  export DEBIAN_FRONTEND=noninteractive
  umask 022
  apt-get update
  apt-get install -y --no-install-recommends diffutils python3 python3-yaml python3-cryptography qrencode iputils-ping iproute2 ca-certificates curl tar gzip
  umask 077
  python3 -I -c 'import sys;sys.exit(sys.version_info < (3,10))' || fail "需要 Python 3.10+"
fi
stage_engine
fetch "https://github.com/SagerNet/sing-box/releases/download/v1.12.12/sing-box-1.12.12-linux-$arch.tar.gz" "$tmp/core.tgz"
echo "$digest  $tmp/core.tgz" | sha256sum -c -
tar -xzf "$tmp/core.tgz" -C "$tmp" --strip-components=1 "sing-box-1.12.12-linux-$arch/sing-box"
fetch 'https://download.panabit.com:9443/json/index.php?r=ecool&action=download&file_md5=a63885d259281cec694eb01e477e319a' "$tmp/client.zip"
python3 -I gateway.py extract "$tmp/client.zip" "$tmp/sdwand"
if [[ $mode == --check ]]; then
  echo "派网客户端、sing-box 和调度核心均已校验，未安装或启动服务。"
  exit 0
fi
core=/usr/local/bin/sing-box
if [[ -e $core || -L $core ]]; then
  cmp -s "$tmp/sing-box" "$core" || fail "已有不同版本 sing-box，未覆盖。请使用手动安装流程。"
else
  install -D -m 755 "$tmp/sing-box" "$core"
fi
bash install.sh "$tmp/client.zip"
install_engine
bash install-panel.sh
systemctl enable --now iwan-panel
echo "管理服务仅监听本机。再次登录请执行 sudo /usr/local/sbin/iwan-login"
if [[ $mode != --no-login ]]; then
  /usr/local/sbin/iwan-login
fi
