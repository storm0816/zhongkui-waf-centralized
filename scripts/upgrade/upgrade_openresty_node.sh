#!/usr/bin/env bash
set -eu
# 此入口一次只操作一台 Node；IP 填本机地址，不填 Master 或负载均衡地址。
if [[ $# -lt 3 ]]; then
    echo '用法: bash upgrade_openresty_node.sh 本机IP http(s)://业务域名:端口/健康路径 check|prepare|apply|rollback [参数]' >&2
    exit 2
fi
# 两个脚本放在同一目录，共用编译、验活、自动回滚逻辑。
exec bash "$(dirname "$0")/upgrade_openresty_master_193.sh" --node "$@"
