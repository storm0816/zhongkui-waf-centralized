# Master 和 Node 升级值班单

本值班单用于 OpenResty 1.31.9.1 手工切换和回滚；日常 Node 升级优先用 [OpenResty 发布中心](OPENRESTY_RELEASE_CENTER.md)。每段单独执行，报错就停。脚本不操作负载均衡、不修改数据库。Master 脚本仅适用于其内置校验地址，不能直接套用到别的 Master。

### 1. 每台机器：准备文件

```bash
# 通过批准的方式把当前项目 scripts/upgrade/ 中的两个升级脚本
# 和 waf/openresty-1.31.9.1.tar.gz 上传到登录账号的 $HOME/openresty-kit。
# 用 root 固定脚本和源码的位置，不从普通用户可写目录运行升级脚本。
cd "$HOME/openresty-kit" && sudo install -d -m 0700 /root/openresty-kit &&
sudo install -m 0700 upgrade_openresty_master_193.sh upgrade_openresty_node.sh /root/openresty-kit/ &&
sudo install -m 0600 openresty-1.31.9.1.tar.gz /root/openresty-kit/
# 以下各段在同一 SSH 会话运行；若重新登录，请重新设置 K 和 SRC。
K=/root/openresty-kit
SRC="$K/openresty-1.31.9.1.tar.gz"
```

### 2. Master：仅在 10.33.1.93 执行

```bash
# 检查旧服务、权限和管理端口；随后校验源码并编译。此段不停服务。
sudo bash "$K/upgrade_openresty_master_193.sh" check &&
sudo bash "$K/upgrade_openresty_master_193.sh" prepare "$SRC"
```

```bash
# 维护窗口：暂停发布和规则变更；若 Master 接业务，先摘流并等连接排空。
# 保留备用 SSH 窗口。记下输出的 BACKUP= 和 Rollback: 命令。
sudo bash "$K/upgrade_openresty_master_193.sh" apply --confirm
# 成功后实际登录管理台，查看节点心跳和日志；若接业务，验证 HTTPS 和上游响应。
# 验收通过再恢复流量。失败转第 4 节，不要继续升级 Node。
```

### 3. Node：先 108.69，再一台生产灰度

```bash
# 每台 Node 先做第 1 节。填写“当前这台”的 IPv4，不是 Master 地址。
read -rp '本机 Node IP: ' IP
# 填真实业务域名、显式端口、只读健康路径，正常必须返回 200。
# 例如 https://app.example.com:443/health；脚本直连本机 IP，保留域名和 TLS 验证。
read -rp '业务健康 URL: ' URL
# 检查并提前编译，不停服务。非 root 主进程、自定义 unit、未知编译参数等情况不要强行升级。
sudo bash "$K/upgrade_openresty_node.sh" "$IP" "$URL" check &&
sudo bash "$K/upgrade_openresty_node.sh" "$IP" "$URL" prepare "$SRC"
```

```bash
# 先在负载均衡摘掉这一台并确认连接排空；没有冗余的业务安排停机窗口。
# 只有摘流完成才执行。脚本不会判断其他机器是否有足够容量。
sudo bash "$K/upgrade_openresty_node.sh" "$IP" "$URL" apply --confirm
# 检查当前主进程的真实版本，预期为 openresty/1.31.9.1。
PID=$(systemctl show openresty -p MainPID --value) && test "$PID" -gt 0 && sudo "/proc/$PID/exe" -v
# 在 Master 看该 Node 心跳和同步状态，并验证正常转发、授权测试规则命中和日志入库。
# 通过才把这台加回负载均衡。先在测试环境演练回滚；生产首台稳定后再扩大批次。
# 同组一次只摘一台；任一失败就停止后续批次。
```

### 4. 仅在需要回滚时执行

```bash
# 若已报告自动回滚成功，只复核旧版和业务，不再执行 rollback。
# 人工验收失败时保持摘流，复制本机 apply 输出的完整 Rollback: 命令执行。
# 若终端记录丢失，在本机查看备份时间，与本次维护窗口核对，不能拿别台机器的备份。
sudo find /var/backups -mindepth 2 -maxdepth 2 -type d -path '/var/backups/zhongkui-openresty-*/before.*' -printf '%TY-%Tm-%Td %TH:%TM %p\n' | sort -r | head
read -rp '本次 BACKUP= 后的完整目录: ' BACKUP
# 下面两条仅取消注释与本机角色对应的一条；Node 仍需设置第 3 节的 IP 和 URL。
# sudo bash "$K/upgrade_openresty_master_193.sh" rollback "$BACKUP" --confirm
# sudo bash "$K/upgrade_openresty_node.sh" "$IP" "$URL" rollback "$BACKUP" --confirm
# 核对旧版已运行、业务已恢复后再加回流量；回滚失败则保持摘流。
sudo systemctl status openresty --no-pager
sudo journalctl -u openresty -n 50 --no-pager
```

若回滚后要复测：保留新版目录，重新执行对应角色的 check，再执行 apply；不要重复 prepare。若 prepare 中途失败，不要删除旧运行环境，先排查编译或依赖错误。
