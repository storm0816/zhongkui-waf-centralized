#!/usr/bin/env bash

set -Eeuo pipefail

ROLE=""
HEALTH_URL=""
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET_DIR="/opt/openresty/zhongkui-waf"
NGINX_BIN="/opt/openresty/nginx/sbin/nginx"
BACKUP_DIR=""
ROLLED_BACK="off"
MMDB_SOURCE="$SCRIPT_DIR/waf/GeoLite2-City.mmdb"
MMDB_TARGET="/opt/openresty/share/GeoIP/GeoLite2-City.mmdb"
MMDB_BACKUP=""

usage() {
    cat <<'EOF'
Usage: sudo ./upgrade.sh --role master|node [--health-url URL]

Upgrade an existing Zhongkui WAF instance without replacing its runtime
configuration. The current project is backed up before code is switched.
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --role) ROLE="${2:?--role requires master or node}"; shift 2 ;;
        --role=*) ROLE="${1#*=}"; shift ;;
        --health-url) HEALTH_URL="${2:?--health-url requires URL}"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage >&2; exit 1 ;;
    esac
done

if [ "$ROLE" != "master" ] && [ "$ROLE" != "node" ]; then
    echo "--role must be master or node" >&2
    exit 1
fi
if [ "$(id -u)" -ne 0 ]; then
    echo "Please run with sudo" >&2
    exit 1
fi
if [ "$SCRIPT_DIR" = "$TARGET_DIR" ]; then
    echo "Run upgrade.sh from the extracted release package, not the installed directory" >&2
    exit 1
fi
if [ ! -f "$SCRIPT_DIR/conf/system-${ROLE}.json" ]; then
    echo "This is not a ${ROLE} release package" >&2
    exit 1
fi
if [ -f "$SCRIPT_DIR/conf/system-$([ "$ROLE" = master ] && echo node || echo master).json" ]; then
    echo "Release package contains the wrong role template" >&2
    exit 1
fi
if [ ! -d "$TARGET_DIR" ] || [ ! -f "$TARGET_DIR/conf/system.json" ]; then
    echo "No existing WAF installation found at $TARGET_DIR; use install.sh for a new server" >&2
    exit 1
fi
if [ ! -x "$NGINX_BIN" ]; then
    echo "OpenResty nginx binary not found: $NGINX_BIN" >&2
    exit 1
fi

timestamp="$(date +%Y%m%d%H%M%S)"
BACKUP_DIR="${TARGET_DIR}.upgrade.bak.${timestamp}"

if [[ $ROLE == master && -z $HEALTH_URL ]]; then HEALTH_URL=http://127.0.0.1:1226/; fi
if [[ -n $HEALTH_URL && ! $HEALTH_URL =~ ^https?:// ]]; then
    echo "[upgrade] health URL must start with http:// or https://" >&2
    exit 1
fi
exec 8>/run/lock/zhongkui-runtime-execution.lock
flock -n 8 || { echo "[upgrade] another runtime update is running" >&2; exit 1; }

worker_pids() {
    [[ "$1" =~ ^[1-9][0-9]*$ ]] || return 1
    ps --ppid "$1" -o pid=,args= | awk '$2=="nginx:" && $3=="worker" && $4=="process" {print $1}'
}

openresty_main_pid() {
    local property
    property=$(systemctl show openresty -p MainPID) || return 1
    printf '%s\n' "${property#MainPID=}"
}

probe() {
    [[ -n $HEALTH_URL ]] || return 0
    local code
    code=$(curl --noproxy '*' --proto '=http,https' --proto-redir '=http,https' -fsSL \
        --max-time 8 --max-redirs 4 -o /dev/null -w '%{http_code}' "$HEALTH_URL") || return 1
    [[ $code == 200 ]]
}

reload_and_verify() {
    local master before worker attempt
    master=$(openresty_main_pid) || return 1
    [[ $master =~ ^[1-9][0-9]*$ ]] || return 1
    before=$(worker_pids "$master") || return 1
    [[ -n $before ]] || return 1
    "$NGINX_BIN" -s reload || return 1
    for attempt in {1..20}; do
        worker=$(worker_pids "$master" | grep -Fxv -e "$before" | sed -n '1p' || true)
        if [[ -n $worker ]]; then
            sleep 1
            if [[ $(openresty_main_pid) == "$master" ]] &&
                worker_pids "$master" | grep -Fx -e "$worker" >/dev/null && probe; then
                echo "[upgrade] verified new nginx worker $worker"
                return 0
            fi
        fi
        sleep 1
    done
    echo "[upgrade] reload was not confirmed by worker and HTTP checks" >&2
    return 1
}

systemctl is-active --quiet openresty &&
    [[ -n $(worker_pids "$(openresty_main_pid)") ]] &&
    probe || { echo "[upgrade] existing service failed baseline validation" >&2; exit 1; }

rollback() {
    [ "$ROLLED_BACK" = "on" ] && return
    ROLLED_BACK="on"
    trap - ERR
    [[ -d $BACKUP_DIR ]] || return 1
    echo "[upgrade] validation failed, rolling back to $BACKUP_DIR" >&2
    if [ -d "$TARGET_DIR" ]; then
        mv "$TARGET_DIR" "${TARGET_DIR}.upgrade.failed.${timestamp}" || true
    fi
    mv "$BACKUP_DIR" "$TARGET_DIR"
    if [ -n "$MMDB_BACKUP" ] && [ -f "$MMDB_BACKUP" ]; then
        mkdir -p "$(dirname "$MMDB_TARGET")"
        mv -f "$MMDB_BACKUP" "$MMDB_TARGET"
    fi
    if "$NGINX_BIN" -t && reload_and_verify; then
        echo "[upgrade] rollback verified" >&2
    else
        echo "[upgrade] rollback verification failed; keep traffic drained" >&2
    fi
    exit 1
}
trap rollback ERR

# Per-server state must survive package upgrades. Rules are also retained so a
# node remains protected until its next successful cluster pull.
PRESERVE_PATHS=(
    "conf/system.json"
    "conf/global.json"
    "conf/intel_sources.json"
    "conf/ipgroup.json"
    "conf/website.json"
    "conf/certificate.json"
    "conf/global_rules"
    "admin/conf/sites.conf"
    "admin/admin/data/user.json"
)

echo "[upgrade] backing up current project to $BACKUP_DIR"
mv "$TARGET_DIR" "$BACKUP_DIR"
cp -a "$SCRIPT_DIR" "$TARGET_DIR"

for relative_path in "${PRESERVE_PATHS[@]}"; do
    source_path="$BACKUP_DIR/$relative_path"
    target_path="$TARGET_DIR/$relative_path"
    if [ -e "$source_path" ]; then
        rm -rf "$target_path"
        mkdir -p "$(dirname "$target_path")"
        cp -a "$source_path" "$target_path"
    fi
done

chown -R webuser:users "$TARGET_DIR" 2>/dev/null || true
mkdir -p /opt/openresty/zhongkui-program-releases
chown -R webuser:users /opt/openresty/zhongkui-program-releases 2>/dev/null || true
mkdir -p /opt/openresty/zhongkui-geoip-releases
chown -R webuser:users /opt/openresty/zhongkui-geoip-releases 2>/dev/null || true

if [ "$ROLE" = "node" ]; then
    cp -f "$TARGET_DIR/deploy/systemd/zhongkui-node-updater.service" /etc/systemd/system/
    cp -f "$TARGET_DIR/deploy/systemd/zhongkui-node-updater.timer" /etc/systemd/system/
    chmod 755 "$TARGET_DIR/bin/node_updater.sh"
    chmod 755 "$TARGET_DIR/bin/geoip_updater.sh"
    systemctl daemon-reload
    systemctl enable --now zhongkui-node-updater.timer
fi

if [ -f "$MMDB_SOURCE" ]; then
    mkdir -p "$(dirname "$MMDB_TARGET")"
    if [ -f "$MMDB_TARGET" ]; then
        MMDB_BACKUP="${MMDB_TARGET}.upgrade.bak.${timestamp}"
        cp -a "$MMDB_TARGET" "$MMDB_BACKUP"
    fi
    mmdb_tmp="${MMDB_TARGET}.upgrade.tmp.${timestamp}"
    cp -a "$MMDB_SOURCE" "$mmdb_tmp"
    mv -f "$mmdb_tmp" "$MMDB_TARGET"
fi

echo "[upgrade] validating nginx configuration"
"$NGINX_BIN" -t
reload_and_verify
trap - ERR

if [ -n "$MMDB_BACKUP" ] && [ -f "$MMDB_BACKUP" ]; then
    rm -f "$MMDB_BACKUP"
fi

echo "[upgrade] complete"
echo "[upgrade] backup retained at $BACKUP_DIR"
