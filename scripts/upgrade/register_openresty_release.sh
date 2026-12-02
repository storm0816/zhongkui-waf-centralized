#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
# Run on the Master. The keyring contains only the independently verified
# official OpenResty source signing key(s), provisioned by the operator.
[[ $EUID == 0 && $# == 3 ]] || {
    echo "Usage: sudo bash $0 VERSION SOURCE.tar.gz SOURCE.tar.gz.asc" >&2
    exit 2
}
version=$1
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ && ${#version} -le 32 ]] || exit 2
root=/opt/openresty/zhongkui-openresty-releases
keyring=/etc/zhongkui-openresty/official-signing.gpg
[[ -f $keyring && ! -L $keyring ]] || { echo "Missing trusted keyring: $keyring" >&2; exit 1; }
install -d -m 0755 "$root"
exec 9>"$root/.register.lock"
flock -n 9
[[ ! -e $root/$version && ! -L $root/$version ]] || { echo "Version already registered" >&2; exit 1; }
stage=$(mktemp -d "$root/.register.XXXXXX")
trap 'rm -rf -- "$stage"' EXIT
install -m 0644 "$2" "$stage/source.tar.gz"
install -m 0644 "$3" "$stage/source.tar.gz.asc"
gpgv --keyring "$keyring" "$stage/source.tar.gz.asc" "$stage/source.tar.gz"
# Refuse mislabeled archives, even when they are signed by the right key.
tar -tzf "$stage/source.tar.gz" | awk -v root="openresty-$version" '
    BEGIN { valid=1 }
    $0 != root && index($0, root "/") != 1 { valid=0 }
    $0 == root "/configure" { found=1 }
    END { exit !(valid && found) }'
sha256sum "$stage/source.tar.gz" | cut -d' ' -f1 > "$stage/sha256"
chmod 0644 "$stage/sha256"
chmod 0755 "$stage"
mv -T -- "$stage" "$root/$version"
trap - EXIT
printf 'Registered OpenResty %s\n' "$version"
