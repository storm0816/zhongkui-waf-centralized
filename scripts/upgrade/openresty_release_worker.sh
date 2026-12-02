#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

home=/etc/zhongkui-openresty
kit=/root/openresty-kit
state=/var/lib/zhongkui-openresty
install -d -m 0755 "$state"
exec 9>"$state/worker.lock"
flock -n 9 || exit 0
exec 8>/run/lock/zhongkui-runtime-execution.lock
flock -n 8 || exit 0
mapfile -t settings < "$home/node.conf"
ip=${settings[0]:-}
health=${settings[1]:-}
master=${settings[2]:-}
[[ $ip =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || exit 2
printf '%s\n' "$ip" > "$state/node-id"
chmod 0644 "$state/node-id"
cmd=(bash "$kit/upgrade_openresty_node.sh" "$ip" "$health")

# Publish a recent, root-generated readiness result without putting compiler
# output or internal paths in the UI. The actual prepare step checks again.
now=$(date +%s)
if [[ ! -f "$state/capability" ]] || (( now - $(stat -c %Y "$state/capability") >= 60 )); then
    capability=ready
    tools_ready=yes
    for tool in gcc make curl tar sha256sum python3; do
        command -v "$tool" >/dev/null || tools_ready=no
    done
    if [[ ! $master =~ ^http://[A-Za-z0-9.-]+(:[0-9]+)?$ ]]; then
        capability=config
    elif [[ $tools_ready != yes ]]; then
        capability=tools
    elif ! df -Pk /opt /var/tmp | awk 'NR>1 && $4 < 1048576 {bad=1} END {exit (NR < 2 || bad)}'; then
        capability=disk
    elif ! "${cmd[@]}" check-runtime > "$state/preflight.log" 2>&1; then
        capability=preflight
    fi
    printf '%s %s\n' "$now" "$capability" > "$state/capability.tmp"
    chmod 0644 "$state/capability.tmp"
    mv -fT "$state/capability.tmp" "$state/capability"
fi
read -r _ capability < "$state/capability"

# Never rerun a cutover when the previous process died. Report failure for
# manual inspection instead; the upgrade script retains its rollback marker.
outbox="$state/report"
save() {
    printf '%s %s %s' "$1" "$2" "$3" > "$outbox.tmp"
    chmod 0644 "$outbox.tmp"
    mv -fT "$outbox.tmp" "$outbox"
    sync -f "$state" 2>/dev/null || sync
}
previous=""
if [[ -f $outbox ]]; then
    previous=$(< "$outbox")
    if [[ $previous == *" running" ]]; then save "${previous%% *}" "$(cut -d' ' -f2 <<< "$previous")" fail; exit 1; fi
fi
[[ $capability == ready ]] || exit 0
path=/opt/openresty/zhongkui-waf/conf/.cluster/openresty-update.task
[[ -f $path && ! -L $path ]] || exit 0
read -r task action deadline version checksum extra <<< "$(< "$path")"
[[ $task =~ ^[0-9a-f]{32}$ && $deadline =~ ^[0-9]{10}$ && -z $extra &&
    $version =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ && ${#version} -le 32 &&
    $checksum =~ ^[0-9a-f]{64}$ ]] || exit 2
export OPENRESTY_TARGET_VERSION=$version OPENRESTY_SOURCE_SHA256=$checksum
[[ $previous != "$task $action "* ]] || exit 0
(( deadline >= $(date +%s) && deadline <= $(date +%s) + 30 )) || exit 0
case "$action" in
    prepare) ;;
    switch) [[ $previous == "$task prepare prepared" ]] || exit 2 ;;
    *) exit 2 ;;
esac
save "$task" "$action" running
log="$state/$task-$action.log"
if [[ $action == prepare ]]; then
    # Reuse a prepared build after rollback only when it matches this host's
    # current legacy build and still passes configuration validation.
    release=/opt/openresty-releases/$version
    if {
        if [[ -f "$release/.prepared" ]]; then
            "${cmd[@]}" check &&
                [[ -f "$release/.source-sha256" && $(< "$release/.source-sha256") == "$checksum" ]] &&
                [[ $(< "$release/.prepared") == "$(/opt/openresty/nginx/sbin/nginx -V 2>&1 | sha256sum)" ]] &&
                "$release/nginx/sbin/nginx" -t -p /opt/openresty/nginx/ -c /opt/openresty/nginx/conf/nginx.conf
        else
            source=$(mktemp "$state/source.XXXXXX")
            trap 'rm -f -- "$source"' EXIT
            curl --disable --proto '=http' --noproxy '*' --fail --silent --show-error \
                --max-time 120 --max-filesize 52428800 --output "$source" \
                "$master/node-release/openresty?version=$version&checksum=$checksum" &&
                "${cmd[@]}" prepare "$source"
        fi
    } > "$log" 2>&1; then
        save "$task" "$action" prepared
    else
        save "$task" "$action" fail
    fi
elif "${cmd[@]}" apply --confirm > "$log" 2>&1; then
    save "$task" "$action" upgraded
elif grep -q '^Rolled back:' "$log"; then
    save "$task" "$action" rolled_back
else
    save "$task" "$action" fail
fi
