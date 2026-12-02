#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

usage() {
    printf '%s\n' "Usage: sudo bash $0 --master --confirm" \
        "       sudo bash $0 --node NODE_IP HEALTH_URL --confirm"
}
case "${1:-}:$#" in
    --help:*|-h:*) usage; exit 0 ;;
    --master:2) [[ $2 == --confirm ]] || { usage >&2; exit 2; }; target=() ;;
    --node:4) [[ $4 == --confirm ]] || { usage >&2; exit 2; }; target=(--node "$2" "$3") ;;
    *) usage >&2; exit 2 ;;
esac
[[ $EUID == 0 ]] || { echo 'Run with sudo' >&2; exit 1; }
unset OPENRESTY_TARGET_VERSION OPENRESTY_SOURCE_SHA256

# Keep the helper after installation so its printed rollback command still works.
kit=$(mktemp -d /root/openresty-1.31.9.1-kit.XXXXXX)
line=$(awk '/^__OPENRESTY_ARCHIVE__$/ {print NR+1; exit}' "$0")
[[ -n $line ]] || { echo 'Package payload missing' >&2; exit 1; }
tail -n +"$line" "$0" | tar -xzf - -C "$kit"
source="$kit/openresty-1.31.9.1.tar.gz"
printf '%s  %s\n' 71d49935bdc186dafc1f4b0a8ba44dba1bf4abc8ca52d4621f2039ec8fdcc95f "$source" | sha256sum -c -
cmd=(bash "$kit/upgrade_openresty_master_193.sh" "${target[@]}")
"${cmd[@]}" check
# Existing prepared builds are vetted again by apply against the running build.
if [[ ! -f /opt/openresty-releases/1.31.9.1/.prepared ]]; then
    "${cmd[@]}" prepare "$source"
fi
"${cmd[@]}" apply --confirm
exit 0
__OPENRESTY_ARCHIVE__
