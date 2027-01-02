#!/usr/bin/env bash
set -euo pipefail

HOST="${FUCKIPV6_DEPLOY_HOST:-relay.xlei.cc}"
USER="${FUCKIPV6_DEPLOY_USER:-root}"
LOCAL_BINARY="${FUCKIPV6_DEPLOY_BINARY:-target/x86_64-unknown-linux-musl/release/fuckipv6}"
REMOTE_BINARY="/tmp/fuckipv6-upgrade-${$}"

if [[ -z "${SSHPASS:-}" ]]; then
    echo "SSHPASS must be provided through the environment." >&2
    exit 1
fi
if [[ ! -x "$LOCAL_BINARY" ]]; then
    echo "deployment binary is not executable: $LOCAL_BINARY" >&2
    exit 1
fi
if ! command -v sha256sum >/dev/null 2>&1; then
    echo "sha256sum is required to verify the installed binary." >&2
    exit 1
fi

SSH_OPTIONS=(-o StrictHostKeyChecking=accept-new -o ConnectTimeout=10)
SSH_CMD=(sshpass -e ssh "${SSH_OPTIONS[@]}")
SCP_CMD=(sshpass -e scp "${SSH_OPTIONS[@]}")
TARGET="$USER@$HOST"
EXPECTED_SHA256="$(sha256sum "$LOCAL_BINARY" | awk '{print $1}')"

cleanup_remote() {
    "${SSH_CMD[@]}" "$TARGET" rm -f "$REMOTE_BINARY" >/dev/null 2>&1 || true
}
trap cleanup_remote EXIT

echo "[1/4] 检查远程服务器 SSH 连通性..."
"${SSH_CMD[@]}" "$TARGET" uname -a

echo "[2/4] 上传新构建到临时路径..."
"${SCP_CMD[@]}" "$LOCAL_BINARY" "$TARGET:$REMOTE_BINARY"

printf '[3/4] 通过统一服务入口升级并启动...\n'
"${SSH_CMD[@]}" "$TARGET" bash -s -- "$REMOTE_BINARY" "$EXPECTED_SHA256" <<'REMOTESCRIPT'
set -euo pipefail

new_binary="$1"
expected_sha256="$2"
installed_binary="/opt/fuckipv6/fuckipv6"
unit="fuckipv6.service"
options_file="/etc/fuckipv6/service.json"

chmod 0755 "$new_binary"
actual_upload_sha256="$(sha256sum "$new_binary" | awk '{print $1}')"
if [[ "$actual_upload_sha256" != "$expected_sha256" ]]; then
    echo "uploaded binary checksum mismatch" >&2
    exit 1
fi

"$new_binary" service upgrade --scope system

systemctl is-enabled --quiet "$unit"
systemctl is-active --quiet "$unit"
unit_exec_start="$(systemctl show -p ExecStart --value "$unit")"
grep -Fq "$installed_binary __service" <<<"$unit_exec_start"

main_pid="$(systemctl show -p MainPID --value "$unit")"
if [[ "$main_pid" == "0" || ! -r "/proc/$main_pid/exe" ]]; then
    echo "systemd service has no running main process" >&2
    exit 1
fi
actual_process_binary="$(readlink -f "/proc/$main_pid/exe")"
if [[ "$actual_process_binary" != "$installed_binary" ]]; then
    echo "systemd is running $actual_process_binary, expected $installed_binary" >&2
    exit 1
fi

installed_sha256="$(sha256sum "$installed_binary" | awk '{print $1}')"
if [[ "$installed_sha256" != "$expected_sha256" ]]; then
    echo "installed binary checksum mismatch" >&2
    exit 1
fi

if [[ ! -r "$options_file" ]]; then
    echo "service options file is missing: $options_file" >&2
    exit 1
fi
webui_port="$(sed -n 's/.*"webui_port":\([0-9][0-9]*\).*/\1/p' "$options_file" | head -n 1)"
if [[ -z "$webui_port" ]]; then
    echo "service WebUI port is missing from $options_file" >&2
    exit 1
fi
if ! command -v curl >/dev/null 2>&1; then
    echo "curl is required to verify WebUI availability" >&2
    exit 1
fi
webui_ok=0
for _ in $(seq 1 10); do
    if curl --fail --silent --max-time 3 "http://127.0.0.1:${webui_port}/" >/dev/null 2>&1 \
        || curl --fail --silent --insecure --max-time 3 "https://127.0.0.1:${webui_port}/" >/dev/null 2>&1; then
        webui_ok=1
        break
    fi
    sleep 1
done
if [[ "$webui_ok" -ne 1 ]]; then
    echo "WebUI did not respond over HTTP or HTTPS on port ${webui_port}" >&2
    exit 1
fi

echo "服务、实际二进制和 WebUI 已验证"
REMOTESCRIPT

echo "[4/4] 查看最近服务日志..."
"${SSH_CMD[@]}" "$TARGET" journalctl -u fuckipv6.service -n 30 --no-pager
