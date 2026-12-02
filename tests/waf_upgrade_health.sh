#!/usr/bin/env bash
set -Eeuo pipefail
source <(sed -n '/^worker_pids()/,/^systemctl is-active/p' upgrade.sh | sed '$d')

NGINX_BIN=true
tick=0
mode=ok
systemctl() { echo 42; }
sleep() { tick=$((tick + 1)); }
worker_pids() {
    if [[ $mode == no_worker || $tick -lt 2 ]]; then echo 101; else echo 102; fi
}
probe() { [[ $mode != bad_http ]]; }

reload_and_verify
tick=0
mode=no_worker
if reload_and_verify; then echo "accepted reload without a new worker" >&2; exit 1; fi
tick=0
mode=bad_http
if reload_and_verify; then echo "accepted failed HTTP probe" >&2; exit 1; fi
echo "WAF upgrade health: OK"
