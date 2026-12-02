#!/usr/bin/env bash

set -Eeuo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
OUTPUT_DIR="$PROJECT_ROOT/dist"
VERSION=""
RELEASE_PROFILE="${RELEASE_PROFILE:-$PROJECT_ROOT/.zhongkui.release.env}"
TEMPLATE_ONLY=off
CONFIG_DIR=""

usage() {
    cat <<'EOF'
Usage: ./scripts/build_release.sh [--version VERSION] [--output-dir DIR] [--profile FILE | --template-only | --config-dir DIR]

Creates role-specific release archives:
  zhongkui-waf-master-VERSION.tar.gz
  zhongkui-waf-node-VERSION.tar.gz

The Git templates stay masked. Production database and Redis values are read
only from the local, ignored release profile.
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --version) VERSION="${2:?--version requires a value}"; shift 2 ;;
        --version=*) VERSION="${1#*=}"; shift ;;
        --output-dir) OUTPUT_DIR="${2:?--output-dir requires a value}"; shift 2 ;;
        --output-dir=*) OUTPUT_DIR="${1#*=}"; shift ;;
        --profile) RELEASE_PROFILE="${2:?--profile requires a value}"; shift 2 ;;
        --profile=*) RELEASE_PROFILE="${1#*=}"; shift ;;
        --template-only) TEMPLATE_ONLY=on; shift ;;
        --config-dir) CONFIG_DIR="${2:?--config-dir requires a directory}"; TEMPLATE_ONLY=on; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage >&2; exit 1 ;;
    esac
done

if [ -z "$VERSION" ]; then
    VERSION="$(sed -n "s/^[[:space:]]*_\?M\.APP_VERSION[[:space:]]*=[[:space:]]*['\"]\([^'\"]*\)['\"].*/\1/p" "$PROJECT_ROOT/lib/constants.lua" | head -n 1)"
fi
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Expected version MAJOR.MINOR.PATCH" >&2; exit 1; }

if [ -n "$CONFIG_DIR" ]; then
    for role in master node; do
        [ -s "$CONFIG_DIR/system-$role.json" ] || { echo "Missing config for $role" >&2; exit 1; }
    done
fi

commands=(tar sha256sum)
[ "$TEMPLATE_ONLY" = on ] || commands+=(node)
for command_name in "${commands[@]}"; do
    command -v "$command_name" >/dev/null 2>&1 || { echo "Required command not found: $command_name" >&2; exit 1; }
done

mkdir -p "$OUTPUT_DIR"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/zhongkui-release.XXXXXX")"
trap 'rm -rf "$WORK_DIR"' EXIT

if [ "$TEMPLATE_ONLY" = off ]; then
[ -f "$RELEASE_PROFILE" ] || { echo "Release profile not found: $RELEASE_PROFILE" >&2; exit 1; }
# Release profiles are often maintained on Windows. Normalize CRLF only in the
# temporary build directory so values do not retain a trailing carriage return.
NORMALIZED_RELEASE_PROFILE="$WORK_DIR/release.env"
tr -d '\r' < "$RELEASE_PROFILE" > "$NORMALIZED_RELEASE_PROFILE"
# The profile is local and ignored by Git. It supplies production package values only.
# shellcheck disable=SC1090
source "$NORMALIZED_RELEASE_PROFILE"

require_value() {
    local name="$1"
    [ -n "${!name:-}" ] || { echo "Missing $name in $RELEASE_PROFILE" >&2; exit 1; }
}

for name in RELEASE_MYSQL_HOST RELEASE_MYSQL_PORT RELEASE_MYSQL_USER RELEASE_MYSQL_PASSWORD RELEASE_REDIS_HOST RELEASE_REDIS_PORT RELEASE_REDIS_PASSWORD \
    RELEASE_LDAP_STATE RELEASE_LDAP_PRIMARY_SERVER RELEASE_LDAP_BIND_USER RELEASE_LDAP_BIND_PASSWORD \
    RELEASE_LDAP_SEARCH_BASE RELEASE_LDAP_USER_ATTRIBUTE RELEASE_LDAP_BIND_TEMPLATE RELEASE_LDAP_START_TLS RELEASE_LDAP_TLS_VERIFY RELEASE_LDAP_TIMEOUT \
    RELEASE_DINGTALK_STATE RELEASE_DINGTALK_WEBHOOK; do
    require_value "$name"
done

validate_ipv4() {
    [[ "$1" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || { echo "Invalid IPv4 address: $1" >&2; exit 1; }
}
validate_ipv4 "$RELEASE_MYSQL_HOST"
validate_ipv4 "$RELEASE_REDIS_HOST"
fi

update_json_connection() {
    local file="$1"
    local role="$2"
    node - "$file" "$role" <<'NODE'
const fs = require("fs");
const [path, role] = process.argv.slice(2);
const config = JSON.parse(fs.readFileSync(path, "utf8"));

config.redis = {
    ...(config.redis || {}),
    host: process.env.RELEASE_REDIS_HOST,
    port: Number(process.env.RELEASE_REDIS_PORT),
    password: process.env.RELEASE_REDIS_PASSWORD,
};
if (role === "master") {
    config.mysql = {
        ...(config.mysql || {}),
        host: process.env.RELEASE_MYSQL_HOST,
        port: Number(process.env.RELEASE_MYSQL_PORT),
        user: process.env.RELEASE_MYSQL_USER,
        password: process.env.RELEASE_MYSQL_PASSWORD,
    };
}
if (role === "master") {
    config.ldap = {
        ...(config.ldap || {}),
        state: process.env.RELEASE_LDAP_STATE,
        servers: [process.env.RELEASE_LDAP_PRIMARY_SERVER, process.env.RELEASE_LDAP_BACKUP_SERVER].filter(Boolean),
        bind_user: process.env.RELEASE_LDAP_BIND_USER,
        bind_password: process.env.RELEASE_LDAP_BIND_PASSWORD,
        search_base: process.env.RELEASE_LDAP_SEARCH_BASE,
        user_attribute: process.env.RELEASE_LDAP_USER_ATTRIBUTE,
        bind_template: process.env.RELEASE_LDAP_BIND_TEMPLATE,
        start_tls: process.env.RELEASE_LDAP_START_TLS,
        tls_verify: process.env.RELEASE_LDAP_TLS_VERIFY,
        timeout: Number(process.env.RELEASE_LDAP_TIMEOUT),
    };
} else {
    delete config.ldap;
    const url = process.env.RELEASE_OPENRESTY_MASTER_URL;
    if (url) {
        if (!/^http:\/\/[A-Za-z0-9.-]+(?::[0-9]+)?$/.test(url)) {
            throw new Error("Invalid RELEASE_OPENRESTY_MASTER_URL");
        }
        config.master = { ...config.master, openresty_release_url: url };
    }
}
config.dingtalk = {
    ...(config.dingtalk || {}),
    state: process.env.RELEASE_DINGTALK_STATE,
    webhook: process.env.RELEASE_DINGTALK_WEBHOOK,
    at_mobiles: process.env.RELEASE_DINGTALK_AT_MOBILES,
};
fs.writeFileSync(path, `${JSON.stringify(config, null, 4)}\n`, "utf8");
NODE
}

build_role_package() {
    local role="$1"
    local package_name="zhongkui-waf-${role}-${VERSION}"
    local stage_dir="$WORK_DIR/$package_name"
    local archive_path="$OUTPUT_DIR/$package_name.tar.gz"

    mkdir -p "$stage_dir"
    tar -C "$PROJECT_ROOT" --exclude='./.git' --exclude='./dist' --exclude='./release' \
        --exclude='./.release-work' --exclude='./.zhongkui.private.env' \
        --exclude='./.zhongkui.release.env' -cf - . | tar -C "$stage_dir" -xf -
    chmod 755 "$stage_dir/install.sh" "$stage_dir/upgrade.sh" \
        "$stage_dir/bin/node_updater.sh" "$stage_dir/bin/geoip_updater.sh"

    sed -i -E "s/^(local )?_M\.APP_VERSION = .*/_M.APP_VERSION = '$VERSION'/" "$stage_dir/lib/constants.lua"
    grep -Fqx "_M.APP_VERSION = '$VERSION'" "$stage_dir/lib/constants.lua"
    if [ -n "$CONFIG_DIR" ]; then
        install -m 0600 "$CONFIG_DIR/system-${role}.json" "$stage_dir/conf/system-${role}.json"
    elif [ "$TEMPLATE_ONLY" = off ]; then
        update_json_connection "$stage_dir/conf/system-${role}.json" "$role"
    fi
    chmod 600 "$stage_dir/conf/system-${role}.json"
    rm -f "$stage_dir/conf/system-$([ "$role" = master ] && echo node || echo master).json"
    rm -rf "$stage_dir/.git" "$stage_dir/.github" "$stage_dir/.codeartsdoer" "$stage_dir/.codex" \
        "$stage_dir/dist" "$stage_dir/release" "$stage_dir/scripts" "$stage_dir/tests" "$stage_dir/.release-work" \
        "$stage_dir/docs/superpowers" 2>/dev/null || true
    rm -f "$stage_dir/ssh" "$stage_dir/.zhongkui.private.env" "$stage_dir/.zhongkui.release.env" \
        "$stage_dir/conf/system.json" "$stage_dir"/*.sha256

    if [ "$role" = node ]; then
        mkdir -p "$stage_dir/scripts/upgrade"
        install -m 755 "$PROJECT_ROOT"/scripts/upgrade/{enable_openresty_worker,openresty_release_worker,upgrade_openresty_node,upgrade_openresty_master_193}.sh \
            "$stage_dir/scripts/upgrade/"
    fi

    (cd "$stage_dir/waf" && sha256sum perl5-5.40.2.tar.gz openssl-3.5.9.tar.gz > el7-sources.sha256)

    rm -f "$archive_path" "$archive_path.sha256"
    tar -C "$WORK_DIR" -czf "$archive_path" "$package_name"
    chmod 600 "$archive_path"
    (
        cd "$OUTPUT_DIR"
        sha256sum "$(basename "$archive_path")" > "$(basename "$archive_path").sha256"
    )
    echo "Release created: $archive_path"
}

export RELEASE_MYSQL_HOST RELEASE_MYSQL_PORT RELEASE_MYSQL_USER RELEASE_MYSQL_PASSWORD
export RELEASE_REDIS_HOST RELEASE_REDIS_PORT RELEASE_REDIS_PASSWORD
export RELEASE_OPENRESTY_MASTER_URL
export RELEASE_LDAP_STATE RELEASE_LDAP_PRIMARY_SERVER RELEASE_LDAP_BACKUP_SERVER RELEASE_LDAP_BIND_USER RELEASE_LDAP_BIND_PASSWORD
export RELEASE_LDAP_SEARCH_BASE RELEASE_LDAP_USER_ATTRIBUTE RELEASE_LDAP_BIND_TEMPLATE RELEASE_LDAP_START_TLS RELEASE_LDAP_TLS_VERIFY RELEASE_LDAP_TIMEOUT
export RELEASE_DINGTALK_STATE RELEASE_DINGTALK_WEBHOOK RELEASE_DINGTALK_AT_MOBILES
build_role_package master
build_role_package node
