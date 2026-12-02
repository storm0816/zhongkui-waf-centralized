#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

target_ip=10.33.1.93
version=1.31.9.1
sha256=71d49935bdc186dafc1f4b0a8ba44dba1bf4abc8ca52d4621f2039ec8fdcc95f
prefix=/opt/openresty/nginx/
conf=${prefix}conf/nginx.conf
legacy=${prefix}sbin/nginx
current=/opt/openresty-current
release=/opt/openresty-releases/$version
dropdir=/etc/systemd/system/openresty.service.d
drop=$dropdir/31-versioned-runtime.conf
backups=/var/backups/zhongkui-openresty-193
unit=openresty.service
health=http://127.0.0.1:1226/
role=master
probe_args=()
# Node 入口传入本机 IP 和业务探测地址；不通过负载均衡探测其他节点。
if [[ ${1:-} == --node ]]; then
    [[ $# -ge 4 ]] || { echo 'Expected: --node IP URL action' >&2; exit 2; }
    role=node; target_ip=$2; health=$3; shift 3
    version=${OPENRESTY_TARGET_VERSION:-$version}
    sha256=${OPENRESTY_SOURCE_SHA256:-$sha256}
    [[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ && ${#version} -le 32 && $sha256 =~ ^[a-f0-9]{64}$ ]] || exit 2
    release=/opt/openresty-releases/$version
    [[ $target_ip =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ && $target_ip != 10.33.1.93 ]] || exit 2
    [[ $health =~ ^https?://([A-Za-z0-9.-]+):([0-9]+)/[^[:space:]]*$ ]] || { echo 'Use http(s)://host:port/path' >&2; exit 2; }
    probe_args=(--resolve "${BASH_REMATCH[1]}:${BASH_REMATCH[2]}:$target_ip")
    backups=/var/backups/zhongkui-openresty-node
fi
pending="$backups/pending-switch"

die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
help() {
    printf '%s\n' "Usage (root on $target_ip):" \
        "  $0 check" \
        "  $0 prepare /absolute/path/openresty-$version.tar.gz" \
        "  $0 apply --confirm" \
        "  $0 rollback /absolute/backup/directory --confirm"
}

property() {
    local result
    result=$(systemctl show "$unit" -p "$1") || return 1
    printf '%s\n' "${result#*=}"
}
pid() { property MainPID; }
exe() { readlink -f "/proc/$(pid)/exe"; }
absent() { [[ ! -e "$1" && ! -L "$1" ]]; }

check_pending_switch() {
    local requested_action=$1 requested_backup=${2:-} interrupted_backup
    [[ -f "$pending" ]] || return 0
    interrupted_backup=$(< "$pending")
    [[ -n "$interrupted_backup" ]] || die "Pending switch marker is empty. Inspect the service before continuing."
    [[ $requested_action == rollback && $requested_backup == "$interrupted_backup" ]] ||
        die "Previous switch was interrupted. Inspect the service and roll back using: $interrupted_backup"
}

probe() {
    local code
    code=$(curl "${probe_args[@]}" --noproxy '*' --silent --show-error --max-time 5 \
        --output /dev/null --write-out '%{http_code}' "$health") || return 1
    printf '%s HTTP=%s\n' "$role" "$code"
    if [[ $role == node ]]; then
        # A bare return inside the EXIT trap can inherit the failed apply status.
        [[ $code == 200 ]] && return 0
        return 1
    fi
    [[ "$code" =~ ^(200|301|302|303|307|308)$ ]]
}

old_layout() {
    local start overrides previous allow_current=${1:-no}
    systemctl is-active --quiet "$unit" || die "Old service is not active"
    [[ $(ps -o euid= -p "$(pid)" | tr -d ' ') == 0 ]] || die "Non-root nginx master: keep its privileges; this procedure has not been validated for it"
    [[ -f "$legacy" && ! -L "$legacy" ]] || die "Unexpected nginx entry point"
    [[ -f "$conf" ]] || die "Configuration missing: $conf"
    start=$(property ExecStart)
    overrides=$(property DropInPaths)
    if [[ -L "$current" ]]; then
        previous=$(readlink "$current")
        [[ $previous =~ ^/opt/openresty-releases/[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ &&
           $(exe) == "$previous/nginx/sbin/nginx" && ( $allow_current == yes || $previous != "$release" ) &&
           ( -z $overrides || $overrides == "$drop" ) &&
           $start == *"argv[]=$current/nginx/sbin/nginx -p $prefix -c $conf ;"* ]] ||
            die "Unexpected versioned installation or target already active"
    else
        [[ $(exe) == "$legacy" && "$start" == *"argv[]=$legacy ;"* && -z "$overrides" ]] &&
            absent "$current" && absent "$drop" || die "Unexpected legacy installation"
    fi
    [[ $(property Type) == forking ]] || die "Unexpected service type"
    [[ $(property PIDFile) == "${prefix}logs/nginx.pid" ]] || die "Unexpected PID path"
    sudo -u webuser sudo -n -- "$legacy" -t
    probe || die "Baseline management endpoint is not responding"
}

new_config() {
    [[ -x "$release/nginx/sbin/nginx" && -f "$release/.prepared" ]] || die "Run prepare first"
    [[ $(< "$release/.prepared") == "$("$legacy" -V 2>&1 | sha256sum)" ]] || die "Legacy build changed since prepare"
    if [[ -n ${OPENRESTY_TARGET_VERSION:-} ]]; then
        [[ -f "$release/.source-sha256" && $(< "$release/.source-sha256") == "$sha256" ]] || die "Prepared source checksum differs"
    fi
    "$release/nginx/sbin/nginx" -t -p "$prefix" -c "$conf"
}

prepare() (
    local source=${1:?source archive required} work f option args active lualib private
    local -a options legacy_options
    old_layout
    absent "$release" || die "Release path exists: $release; review it before retrying"
    [[ -f "$source" ]] || die "Source archive not found: $source"
    work=$(mktemp -d /var/tmp/openresty-193-build.XXXXXX)
    trap 'rm -rf -- "$work"' EXIT
    cp -- "$source" "$work/source.tar.gz"
    cd "$work"
    printf '%s  source.tar.gz\n' "$sha256" | sha256sum -c -
    tar -xzf source.tar.gz
    cd "openresty-$version"
    options=(--with-http_ssl_module --with-http_v2_module --with-http_realip_module
        --with-http_sub_module --with-http_stub_status_module --with-http_auth_request_module
        --with-http_secure_link_module --with-stream --with-stream_ssl_module
        --with-stream_realip_module --without-mail_pop3_module
        --without-mail_imap_module --without-mail_smtp_module)
    active=$(exe)
    lualib="${active%/nginx/sbin/nginx}/lualib"
    args=$("$legacy" -V 2>&1 | sed -n 's/^configure arguments: //p')
    [[ -n $args ]] || die "Cannot read active build arguments"
    private=/opt/openresty-deps/openssl-3.5.9
    if [[ $args == *"$private/"* ]]; then
        local old_cc="--with-cc-opt='-O2 -I$private/include'"
        local old_ld="--with-ld-opt='-Wl,-rpath,${active%/nginx/sbin/nginx}/luajit/lib -L$private/lib -Wl,-rpath,$private/lib'"
        [[ $args == *"$old_cc"* && $args == *"$old_ld"* ]] ||
            die "Unreviewed private OpenSSL build options"
        [[ -r $private/include/openssl/ssl.h && -r $private/lib/libssl.so && -r $private/lib/libcrypto.so ]] ||
            die "Private OpenSSL dependency is incomplete"
        args=${args/"$old_cc"/}
        args=${args/"$old_ld"/}
        unset CPPFLAGS CFLAGS CXXFLAGS LDFLAGS LIBS XCFLAGS C_INCLUDE_PATH CPATH \
            LIBRARY_PATH LD_LIBRARY_PATH PKG_CONFIG_PATH PKG_CONFIG_LIBDIR \
            MAKEFLAGS MFLAGS MAKEOVERRIDES LUAJIT_LIB LUAJIT_INC
        export PKG_CONFIG_LIBDIR="$private/lib/pkgconfig"
        options+=("--with-cc-opt=-I$private/include"
            "--with-ld-opt=-L$private/lib -Wl,-rpath,$private/lib"
            "--with-luajit-xcflags=-I$private/include"
            "--with-luajit-ldflags=-L$private/lib -Wl,-rpath,$private/lib")
    fi
    read -r -a legacy_options <<< "$args"
    for option in "${legacy_options[@]}"; do
        case "$option" in
            --prefix=/opt/openresty/nginx|--user=webuser|--group=users|--with-cc-opt=-O2|\
            --prefix=/opt/openresty-releases/*/nginx|\
            --with-ld-opt=-Wl,-rpath,/opt/openresty/luajit/lib|\
            --with-ld-opt=-Wl,-rpath,/opt/openresty-releases/*/luajit/lib|\
            --add-module=../ngx_devel_kit-*|--add-module=../echo-nginx-module-*|\
            --add-module=../xss-nginx-module-*|--add-module=../ngx_coolkit-*|\
            --add-module=../set-misc-nginx-module-*|--add-module=../form-input-nginx-module-*|\
            --add-module=../encrypted-session-nginx-module-*|--add-module=../srcache-nginx-module-*|\
            --add-module=../ngx_lua-*|--add-module=../ngx_lua_upstream-*|\
            --add-module=../headers-more-nginx-module-*|--add-module=../array-var-nginx-module-*|\
            --add-module=../memc-nginx-module-*|--add-module=../redis2-nginx-module-*|\
            --add-module=../redis-nginx-module-*|--add-module=../rds-json-nginx-module-*|\
            --add-module=../rds-csv-nginx-module-*|--add-module=../ngx_stream_lua-*|--add-module=../lua-resty-openssl-aux-module-*)
                ;;
            --without-pcre2|--with-stream_ssl_preread_module|--without-http_fastcgi_module)
                options+=("$option")
                ;;
            *)
                [[ " ${options[*]} " == *" $option "* ]] || die "Unreviewed build argument: $option"
                ;;
        esac
    done
    # 构建临时目录仍只有 root 可进；正式运行库必须允许 worker 读取。
    umask 022
    ./configure --prefix="$release" --user=webuser --group=users "${options[@]}"
    nice -n 10 make -j2
    make install
    for f in lfs.so libinjection.so _openssl.so openssl.lua; do
        install -m 0644 "$lualib/$f" "$release/lualib/$f"
    done
    cp -R "$lualib/openssl" "$release/lualib/"
    "$release/bin/resty" -e 'assert(require("lfs")); assert(require("openssl.hmac"))'
    "$release/nginx/sbin/nginx" -V
    "$release/nginx/sbin/nginx" -t -p "$prefix" -c "$conf"
    "$legacy" -V 2>&1 | sha256sum > "$release/.prepared"
    printf '%s\n' "$sha256" > "$release/.source-sha256"
    printf 'Prepared: %s\n' "$release"
)

restore() {
    # 只恢复本机保存的二进制和服务入口，不覆盖业务数据。
    local backup=$1 tmp previous="" target="$release"
    [[ "$backup" == "$backups/"* && $(realpath -e -- "$backup") == "$backup" &&
       -f "$backup/nginx" && -f "$backup/old-version" ]] || return 1
    if [[ -f "$backup/target-release" ]]; then target=$(< "$backup/target-release"); fi
    if [[ -f "$backup/previous-release" ]]; then
        previous=$(< "$backup/previous-release")
        [[ $previous =~ ^/opt/openresty-releases/[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ &&
           -x "$previous/nginx/sbin/nginx" ]] || return 1
    fi
    if ! absent "$current"; then
        [[ -L "$current" && ( $(readlink "$current") == "$target" || $(readlink "$current") == "$previous" ) ]] || return 1
    fi
    systemctl stop "$unit" || return 1
    [[ $(pid) == 0 ]] || return 1
    tmp=$(mktemp "${legacy}.rollback.XXXXXX") || return 1
    install -m 0755 "$backup/nginx" "$tmp" || return 1
    mv -fT -- "$tmp" "$legacy" || return 1
    if [[ -n $previous ]]; then
        if [[ -f "$backup/drop-in" ]]; then
            install -m 0644 "$backup/drop-in" "$drop" || return 1
        else
            rm -f -- "$drop" || return 1
        fi
        ln -snfT -- "$previous" "$current" || return 1
    else
        rm -f -- "$drop" || return 1
        if [[ -L "$current" ]]; then unlink "$current" || return 1; fi
    fi
    systemctl daemon-reload || return 1
    sudo -u webuser sudo -n -- "$legacy" -t || return 1
    systemctl start "$unit" || return 1
    [[ $(exe) == "${previous:+$previous/nginx/sbin/nginx}" || ( -z $previous && $(exe) == "$legacy" ) ]] || return 1
    cmp -s "$backup/old-version" <("$legacy" -v 2>&1) || return 1
    probe || return 1
    if [[ -f "$pending" && $(< "$pending") == "$backup" ]]; then
        rm -f -- "$pending" || return 1
    fi
    printf 'Rolled back: %s\n' "$backup"
}

apply() (
    local backup wrapper master workers i
    old_layout
    new_config
    install -d -m 0700 "$backups"
    backup=$(mktemp -d "$backups/before.XXXXXX")
    cp -a -- "$legacy" "$backup/nginx"
    printf '%s\n' "$release" > "$backup/target-release"
    if [[ -L $current ]]; then
        readlink "$current" > "$backup/previous-release"
        if [[ -f "$drop" ]]; then cp -a -- "$drop" "$backup/drop-in"; fi
    fi
    "$legacy" -v > "$backup/old-version" 2>&1
    systemctl cat "$unit" > "$backup/unit-before.txt"
    tar -czf "$backup/config.tar.gz" -C /opt/openresty \
        nginx/conf zhongkui-waf/conf zhongkui-waf/admin/conf
    printf 'BACKUP=%s\n' "$backup"
    # Persist the rollback location before stopping nginx. A killed process
    # must not let a later invocation start another cutover blindly.
    printf '%s\n' "$backup" > "$backup/pending"
    mv -fT -- "$backup/pending" "$pending"
    sync -f "$backups" 2>/dev/null || sync
    on_failure() {
        trap - EXIT INT TERM
        printf 'Apply did not finish; restoring previous runtime.\n' >&2
        restore "$backup" || printf 'Automatic rollback FAILED. Keep traffic drained. Backup: %s\n' "$backup" >&2
        exit 1
    }
    # 从停旧服务开始，任一步失败都走回滚；上面的检查失败不会停机。
    trap on_failure EXIT
    trap 'exit 130' INT TERM
    systemctl stop "$unit"
    [[ $(pid) == 0 ]]
    ln -snfT -- "$release" "$current"
    install -d -m 0755 "$dropdir"
    cat > "$drop" <<'EOF'
[Service]
ExecStart=
ExecStart=/opt/openresty-current/nginx/sbin/nginx -p /opt/openresty/nginx/ -c /opt/openresty/nginx/conf/nginx.conf
ExecReload=
ExecReload=/opt/openresty-current/nginx/sbin/nginx -p /opt/openresty/nginx/ -c /opt/openresty/nginx/conf/nginx.conf -s reload
ExecStop=
ExecStop=/opt/openresty-current/nginx/sbin/nginx -p /opt/openresty/nginx/ -c /opt/openresty/nginx/conf/nginx.conf -s quit
EOF
    wrapper=$(mktemp "${legacy}.wrapper.XXXXXX")
    cat > "$wrapper" <<'EOF'
#!/bin/sh
exec /opt/openresty-current/nginx/sbin/nginx -p /opt/openresty/nginx/ -c /opt/openresty/nginx/conf/nginx.conf "$@"
EOF
    chmod 0755 "$wrapper"
    mv -fT "$wrapper" "$legacy"
    systemctl daemon-reload
    sudo -u webuser sudo -n -- "$legacy" -t
    systemctl start "$unit"
    systemctl is-active --quiet "$unit"
    [[ $(exe) == "$release/nginx/sbin/nginx" ]]
    master=$(pid)
    "/proc/$master/exe" -v
    probe
    workers=$(pgrep -P "$master" -x nginx)
    sudo -u webuser sudo -n -- "$legacy" -s reload
    for i in {1..10}; do
        if pgrep -P "$master" -x nginx | grep -Fxv -e "$workers" >/dev/null; then break; fi
        sleep 1
    done
    pgrep -P "$master" -x nginx | grep -Fxv -e "$workers" >/dev/null
    [[ $(pid) == "$master" ]]
    probe
    rm -- "$pending"
    trap - EXIT INT TERM
    printf 'Runtime switched. Complete manual acceptance before restoring traffic.\n'
    if [[ $role == node ]]; then
        printf 'Rollback: sudo bash %q --node %q %q rollback %q --confirm\n' "$0" "$target_ip" "$health" "$backup"
    else
        printf 'Rollback: sudo bash %q rollback %q --confirm\n' "$0" "$backup"
    fi
)

action=${1:-help}
case "$action:$#" in
    help:*|-h:*|--help:*) help; exit 0 ;;
    check:1|check-runtime:1|prepare:2) ;;
    apply:2) [[ $2 == --confirm ]] || die "Missing --confirm" ;;
    rollback:3) [[ $3 == --confirm ]] || die "Missing --confirm" ;;
    *) help >&2; exit 2 ;;
esac
[[ $EUID == 0 ]] || die "Run as root"
ip -o -4 addr show | awk -v ip="$target_ip" '{split($4,a,"/"); if(a[1]==ip) found=1} END {exit !found}' ||
    die "Target IP $target_ip is not assigned to this server"
exec 9>/run/lock/zhongkui-openresty-193.lock
flock -n 9 || die "An OpenResty migration is already running"
check_pending_switch "$action" "${2:-}"
# 同时核对地址和 WAF 的实际角色，避免误把 Master 当成 Node。
python3 -c 'import json,sys; c=json.load(open("/opt/openresty/zhongkui-waf/conf/system.json")); sys.exit(0 if c["master"]["state"]==sys.argv[1] else 1)' \
    "$([[ $role == master ]] && echo on || echo off)" || die "Unexpected WAF role or unavailable python3"
case "$action" in
    check) old_layout; "$legacy" -V; printf 'Preflight passed\n' ;;
    check-runtime) old_layout yes ;;
    prepare) prepare "$2" ;;
    apply) apply ;;
    rollback) restore "$2" || die "Rollback failed; keep traffic drained and inspect systemd logs" ;;
esac
