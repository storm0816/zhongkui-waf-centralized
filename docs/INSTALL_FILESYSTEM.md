# V3.0.0 安装前后系统文件清单

适用于在干净的 Rocky Linux 9 或 CentOS 7 x86_64 上，用 Master 或 Node 安装包执行 `./install.sh`。本清单根据安装及升级脚本整理，不是某台干净机器的实测差异。依赖包、实际文件权限、systemd 链接和包管理器产生的文件，以目标机的安装前后快照为准。

## 安装前

- 系统已有 `/etc`、`/usr`、`/var` 等基础目录；这些目录本身不是 WAF 新增的。
- 将安装包解压到运维选定的目录。此时的安装脚本、角色模板、源码包等是解压产物，不是运行文件。运行配置还未生成。
- 干净机器不应有运行中的 OpenResty、`/opt/openresty-current` 或目标版本目录。已有安装应走升级流程，不要作为干净系统重装。
- Master 默认使用已有 MySQL 和 Redis；Node 默认使用已有 Redis，不安装或使用本地 MySQL。

## 完成安装后：Master 和 Node 共有

| 路径 | 说明 |
| --- | --- |
| `/opt/openresty/zhongkui-waf/` | WAF 部署目录；含 Lua 程序、管理端文件、脚本、安装包内的模板及资源。Node 含管理端文件不代表会启用管理端监听。 |
| `/opt/openresty/zhongkui-waf/conf/system.json` | 从角色模板生成，是真正使用的 WAF 配置。查看或迁移请保护其中的凭据。原模板不是运行配置。 |
| `/opt/openresty/nginx/conf/nginx.conf`、同目录其他配置 | 运行中的 Nginx 主配置和辅助配置；默认由包内模板生成。两角色加载 WAF 和站点配置，Master 默认还加载管理端配置。 |
| `/opt/openresty/nginx/html/` | 默认网页及静态内容；首次安装时由 OpenResty 安装目录复制。 |
| `/opt/openresty/nginx/sbin/nginx` | 兼容入口脚本，指向当前 OpenResty，不是实际 Nginx 二进制。 |
| `/opt/openresty/nginx/logs/` | Nginx 日志、运行 PID，以及安装器创建的 `hack/` 子目录；哪些日志文件会写入取决于配置。 |
| `/opt/openresty-releases/1.31.9.1/` | 版本化运行目录，含实际二进制 `nginx/sbin/nginx`、LuaJIT、lualib 等。其中 `lualib/` 也装入 luaossl、LuaFileSystem 和 libinjection。 |
| `/opt/openresty-current` | 指向当前运行版本的软链接，由安装和切换流程维护，不要手工删除。 |
| `/opt/openresty/share/GeoIP/GeoLite2-City.mmdb` | 运行时 GeoIP 数据。正常安装包已内置这个文件。 |
| `/opt/openresty/zhongkui-program-releases/`、`/opt/openresty/zhongkui-geoip-releases/` | 安装器会在两种角色上创建这两个目录，即使它们是空的。Master 创建版本快照后才会在这里看到正式发布内容。 |
| `/usr/lib/systemd/system/openresty.service` | OpenResty 服务定义。启用服务后，systemd 通常还会在 `/etc/systemd/system/multi-user.target.wants/` 下生成链接。 |
| `/etc/sudoers.d/webuser` | 安装器创建或覆盖的 sudo 规则，允许 `webuser` 通过指定入口执行 Nginx 校验和重载。 |
| `/home/webuser/` 及系统账号记录 | 只有原来没有 `webuser` 时才创建；涉及 `/etc/passwd`、`/etc/shadow`、组及相关账号记录，具体由系统的 `useradd` 决定。 |
| `/usr/local/src/` | 缓存包内 OpenResty、MaxMindDB、libinjection、luaossl、LuaFileSystem、Redis 和 GeoIP 源码或离线包。部分依赖的解压目录也会留下；临时 OpenResty 构建目录在正常退出时清理。发现 Redis 离线压缩包不代表已安装 Redis 服务。 |
| `/usr/local/lib/`、`/usr/local/include/`、`/usr/local/bin/` 等 | `libmaxminddb` 的默认安装位置，实际文件由该依赖的 `make install` 决定。安装脚本还会向 `/etc/ld.so.conf.d/local.conf` 追加库目录，并刷新动态库缓存。 |
| 系统软件包及其元数据 | 缺失的编译器、开发头文件、解压工具等由 yum/apt 安装；相关系统文件、缓存和日志按系统版本而异，不归 WAF 运行目录管理。 |

## Node 额外新增

| 路径 | 出现条件和用途 |
| --- | --- |
| `/etc/systemd/system/zhongkui-node-updater.service`、`zhongkui-node-updater.timer` | Node 安装自动部署并启用。定时器处理 WAF 程序和 GeoIP 发布。 |
| `/etc/systemd/system/zhongkui-openresty-worker.service`、`zhongkui-openresty-worker.timer` | Node 默认安装并启用定时器，可显式关闭。如果没配置 Master 发布地址，定时器仍可能显示启用，但没有 `node.conf`，服务不领取升级任务。 |
| `/etc/zhongkui-openresty/node.conf` | 只有执行器配置完成时才有。一般由安装器根据 Node 模板自动生成，含本机 IP、业务探测地址、Master 发布地址。**平时不用管，不要删。** 安装完成后修改 JSON 不会自动重写此文件。 |
| `/root/openresty-kit/` | 配置完成时安装的 root 专用执行器，含 `openresty_release_worker.sh`、`upgrade_openresty_node.sh` 和共享升级脚本。无需手工复制或改权限。 |
| `/etc/systemd/system/timers.target.wants/` 下对应链接 | systemd 启用定时器时自动维护；不是额外的配置副本。 |
| `/var/lib/zhongkui-openresty/` | 执行器运行后生成：节点身份、预检结果、锁、任务回报和执行日志。没发生升级任务时，任务日志不一定存在。 |
| `/opt/openresty/zhongkui-waf/conf/.cluster/` | 节点同步和领取任务后产生的本地状态，例如 WAF、GeoIP 和 OpenResty 任务文件。不是手工配置入口。 |
| `/run/lock/zhongkui-runtime-execution.lock` 等 | 定时任务执行时使用的系统运行锁，不是持久配置。 |

## Master 后续操作才新增

- 创建 WAF 或 GeoIP 版本时，对应发布目录才出现快照或数据文件。
- 网页上传与登记 OpenResty 版本需要另行初始化上传目录 `/opt/openresty/zhongkui-openresty-uploads/web/` 和官方签名公钥 `/etc/zhongkui-openresty/official-signing.gpg`。验签登记后才写入 `/opt/openresty/zhongkui-openresty-releases/<版本>/`，不是默认新装产物。
- Master 启动后会按配置连接 MySQL、Redis 并初始化项目需要的表或运行数据。若连接外部服务，这些数据不在本机文件系统中。

## 仅在特定环境或操作时新增

| 场景 | 新增或修改 |
| --- | --- |
| CentOS 7 / EL7，未预装独立依赖 | `/opt/openresty-deps/perl-5.40.2/` 和 `/opt/openresty-deps/openssl-3.5.9/`。不覆盖系统 Perl/OpenSSL；已安装且可用时复用。Rocky Linux 9 不走此分支。 |
| 显式安装本机 Redis | `/opt/openresty/redis16381/`（程序、配置、PID、日志及配置决定的持久化文件）、`/usr/lib/systemd/system/redis16381.service` 和启用链接；默认不装。服务定义可能包含连接凭据，不要直接贴到工单。 |
| Master 显式初始化本机 MySQL | 视系统创建 MySQL 软件包、服务、数据和日志目录，并初始化 `zhongkui_waf` 库。数据目录以实际 MySQL 设置为准，不是 WAF 自定义固定目录。 |
| 自定义包缺少 GeoIP 数据 | 脚本尝试安装 `/usr/local/bin/geoipupdate`、追加 `/usr/local/etc/GeoIP.conf`，并写入 root 的 crontab。**当前脚本使用 `crontab -`，会替换原 root crontab**；标准包带 GeoIP 文件，不走此分支。 |
| WAF 程序升级或 OpenResty 切换 | WAF 会生成 `/opt/openresty/zhongkui-waf.upgrade.bak.*` 或相应发布备份。OpenResty 自动切换会使用 `/etc/systemd/system/openresty.service.d/31-versioned-runtime.conf` 和 `/var/backups/zhongkui-openresty-node/`，并可能暂留回滚标记。干净新装不需要这些备份和覆盖文件。 |

## 实机对比方法

以 root 在**同一台干净测试机**执行，安装前运行 `snapshot before`，安装结束后运行 `snapshot after`。不读取配置内容，也不删除任何文件。建议先区分安装包的解压路径，避免把解压本身误记为系统安装。

```bash
umask 077
mkdir -p /root/waf-install-audit

snapshot() {
    local out="/root/waf-install-audit/$1"
    find /etc /opt /usr/local /usr/lib/systemd/system /var/lib /var/backups /home /root /run/lock \
        -path /root/waf-install-audit -prune -o -printf '%p\t%y\t%m\t%u:%g\t%l\n' |
        LC_ALL=C sort > "$out.paths"
    if command -v rpm >/dev/null; then
        rpm -qa | LC_ALL=C sort > "$out.packages"
    elif command -v dpkg-query >/dev/null; then
        dpkg-query -W | LC_ALL=C sort > "$out.packages"
    fi
    systemctl list-unit-files --no-pager > "$out.units"
    ss -lntup > "$out.listeners"
}

snapshot before
# 在这里安装 WAF
snapshot after

diff -u /root/waf-install-audit/{before,after}.paths
diff -u /root/waf-install-audit/{before,after}.packages
diff -u /root/waf-install-audit/{before,after}.units
diff -u /root/waf-install-audit/{before,after}.listeners
```

路径清单比对文件类型、权限、属主和软链接，但不比较内容；已存在且内容改变的文件（例如 `/etc/ld.so.conf.d/local.conf`）需单独核对。系统软件包带来的完整路径可用 `rpm -ql 包名` 或 `dpkg-query -L 包名` 查阅。
