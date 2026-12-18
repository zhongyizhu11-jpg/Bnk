#!/usr/bin/env bash
# Build a standalone installer from the reviewed project files, never local configs.
set -euo pipefail
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
tar -czf "$tmp/app.tgz" gateway.py relay.py landing.py policytools.py ops.py iwan-user@.service iwan-maintenance.service iwan-maintenance.timer iwan-alerts.service iwan-alerts.timer subscriptions.py adminops.py panel.py panel.html login.py install.sh install-panel.sh oneclick.sh iwan-panel.service iwan-tunnel@.service iwan-proxy@.service
cat <<'BOOT'
#!/usr/bin/env bash
set -euo pipefail
umask 077
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
base64 -d > "$work/app.tgz" <<'IWAN_DATA'
BOOT
base64 "$tmp/app.tgz"
echo IWAN_DATA
echo "digest=$(sha256sum "$tmp/app.tgz" | cut -d' ' -f1)"
cat <<'BOOT'
echo "$digest  $work/app.tgz" | sha256sum -c -
tar -xzf "$work/app.tgz" -C "$work"
bash "$work/oneclick.sh" "$@"
BOOT
