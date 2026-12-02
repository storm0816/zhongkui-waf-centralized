#!/usr/bin/env bash
set -euo pipefail

if [[ ${1:-} == --from-system ]]; then
    [[ $# == 3 && $3 =~ ^[0-9]+$ ]] || exit 2
    [[ $(id -u) == 0 ]] || exit 1
    json_python=$(command -v python3 || command -v python)
    master=$("$json_python" -c 'import json,sys; print(json.load(open(sys.argv[1])).get("master", {}).get("openresty_release_url", ""))' "$2")
    if [[ -z $master ]]; then
        echo "OpenResty upgrade registration pending: set master.openresty_release_url in the Node configuration." >&2
        install -m 0644 "$(dirname "$0")"/../../deploy/systemd/zhongkui-openresty-worker.{service,timer} /etc/systemd/system/
        systemctl daemon-reload
        systemctl enable --now zhongkui-openresty-worker.timer
        exit 0
    fi
    ip=${ZHONGKUI_NODE_IP:-${NODE_IP:-}}
    if [[ -z $ip ]]; then
        ip=$( (hostname -I 2>/dev/null || hostname -i) | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' | sed -n '1p')
    fi
    temp=$(mktemp)
    trap 'rm -f -- "$temp"' EXIT
    printf '%s\n' "$ip" "http://$ip:$3/" "$master" > "$temp"
    bash "$0" "$temp"
    exit
fi

check_only=no
if [[ ${1:-} == --check-config ]]; then
    check_only=yes
    shift
fi
if [[ $# != 1 ]]; then
    echo "Usage: $0 [--check-config] NODE_CONFIG | --from-system SYSTEM_JSON PORT" >&2
    exit 2
fi
if [[ ! -r $1 ]]; then
    echo "Missing Node configuration: $1" >&2
    exit 2
fi
mapfile -t settings < "$1"
ip=${settings[0]:-}
health=${settings[1]:-}
master=${settings[2]:-}
if [[ ${#settings[@]} != 3 || ! $ip =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ||
    ! $health =~ ^https?://[A-Za-z0-9.-]+:[0-9]+/[^[:space:]]*$ ||
    ! $master =~ ^http://[A-Za-z0-9.-]+(:[0-9]+)?$ ]]; then
    echo "Expected three lines: Node IPv4, direct health URL with port, Master HTTP base URL." >&2
    exit 2
fi
if ! ip -4 -o addr show | awk -v target="$ip" '{split($4,a,"/"); if (a[1]==target) found=1} END {exit !found}'; then
    echo "Node IP is not configured on this host: $ip" >&2
    exit 2
fi
[[ $check_only == no ]] || exit 0
[[ $(id -u) == 0 ]] || { echo "Run as root." >&2; exit 1; }

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
units="$here/../../deploy/systemd"
kit=/root/openresty-kit
cfg=/etc/zhongkui-openresty/node.conf
timer=zhongkui-openresty-worker.timer

bash "$here/upgrade_openresty_node.sh" "$ip" "$health" check-runtime
if [[ -f $cfg ]] && ! cmp -s "$1" "$cfg"; then
    echo "Existing $cfg differs. Review it before reconfiguring the worker." >&2
    exit 1
fi
if systemctl is-active --quiet zhongkui-openresty-worker.service; then
    echo "An OpenResty worker run is active; retry when idle." >&2
    exit 1
fi
install -d -m 0700 "$kit" /etc/zhongkui-openresty
install -m 0700 "$here"/{openresty_release_worker,upgrade_openresty_node,upgrade_openresty_master_193}.sh "$kit/"
if [[ ! -f $cfg ]]; then
    install -m 0600 "$1" "$cfg"
fi
install -m 0644 "$units"/zhongkui-openresty-worker.{service,timer} /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now "$timer"
systemctl is-active --quiet "$timer"
echo "OpenResty release worker timer enabled."
