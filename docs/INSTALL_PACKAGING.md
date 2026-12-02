# 安装包与发布流程

安装后在 `/opt`、`/etc`、`/usr` 等目录新增什么，见 [安装前后系统文件清单](INSTALL_FILESYSTEM.md)。

## 1. 项目目录约定

- `install.sh`：Linux 安装入口，负责编译 OpenResty、安装依赖并部署 WAF。
- `waf/`：离线依赖包，包括 OpenResty、Redis、GeoIP 和编译依赖。
- `conf/system-master.json`：master 角色配置模板。
- `conf/system-node.json`：node 角色配置模板。
- `conf/system.json`：运行时配置，由安装脚本根据角色模板生成，不进入发布包。
- `dist/`：本地生成的版本安装包，不提交 Git；旧产物与校验文件保存在 `dist/history/`。

发布包默认包含离线依赖，适合在没有公网下载条件的 Linux 服务器上安装。`GeoLite2-City.mmdb` 和 Redis 离线包体积较大，发布包可能超过 100 MB。

V3.0.0 安装包内置已验签的 OpenResty `1.31.9.1` 源码，安装时会再次校验 SHA-256。编译后的程序、LuaJIT 和 WAF 扩展放在 `/opt/openresty-releases/1.31.9.1`；systemd 使用 `/opt/openresty-current` 固定入口。原配置、日志和 WAF 仍在 `/opt/openresty`，已有 WAF 脚本通过 `/opt/openresty/nginx/sbin/nginx` 兼容入口调用当前版本。

这是安装包，不是运行中环境的升级包。安装脚本不覆盖运行中的 OpenResty 或已有版本化运行环境。现网迁移使用独立的安装、切换和回滚流程，不要重跑 `install.sh --fresh`。

`upgrade.sh` 升级的是 WAF 代码。它在重载后核对新 Nginx worker 是否已启动并仍存活；Master 默认检查本机管理台 HTTP 响应，Node 可通过 `--health-url URL` 指定直连本机的业务探测地址。验活失败时脚本恢复旧代码并复查，升级仍以失败退出。业务及集群心跳仍需现场验收。

## 2. 生成安装包

在项目根目录执行：

```bash
chmod +x install.sh scripts/build_release.sh
./scripts/build_release.sh
```

脚本默认从 `lib/constants.lua` 读取版本号，只生成 Master 和 Node 两个角色包，每个包附带同名 `.sha256`：

```text
dist/zhongkui-waf-master-3.0.0.tar.gz
dist/zhongkui-waf-node-3.0.0.tar.gz
```

也可以显式指定版本和输出目录：

```bash
./scripts/build_release.sh --version 3.0.0 --output-dir /tmp/zhongkui-release
```

两个包都在目标主机上编译 OpenResty；制作压缩包不依赖目标系统。两包都附带独立 Perl/OpenSSL 源码，只有检测到 CentOS 7（EL7）才会安装或复用独立依赖；Rocky Linux 9 使用系统构建依赖。

构建机需要保存一个未提交的 `.zhongkui.release.env`，其中保存生产 MySQL/Redis、LDAP 与钉钉参数。Git 内的模板始终是 `10.10.10.10` 与空口令占位值；构建脚本仅在生成压缩包时注入发布参数。发布包会排除 `.git`、`.zhongkui.private.env`、`.zhongkui.release.env`、`conf/system.json`、构建输出、历史备份和内部计划文档。生成后应先校验：

```bash
(cd dist && sha256sum -c zhongkui-waf-master-3.0.0.tar.gz.sha256)
tar -tzf dist/zhongkui-waf-master-3.0.0.tar.gz | grep -E '(^|/)(ssh|\.zhongkui\.private\.env|\.zhongkui\.release\.env)$|conf/system.json'
```

第二条命令应没有输出。

为生产 Node 预置 OpenResty 发布地址时，用 `RELEASE_OPENRESTY_MASTER_URL` 指定实际 Master 管理地址；不要用 Redis 地址代替。生产包可能含环境凭据，仅限授权人员分发。

## 3. 安装前配置

### CentOS 7 x86_64：独立 OpenSSL

发布包中的 `install.sh` 会优先复用已安装的独立 OpenSSL 3.5.9；没有时会校验并编译包内 Perl 和 OpenSSL。默认不用手动编译。如果新 Node 的 80 端口已被占用，可执行 `./install.sh --role=node --listen-port=18080`，只修改新生成的 Nginx 配置。

如需手动预装，在解压后的 Master 或 Node 安装包根目录，用 root 逐条执行。任一步失败就停止。不要覆盖已有的依赖目录。

```bash
(cd waf && sha256sum -c el7-sources.sha256)
mkdir /usr/local/src/openresty-deps-build
cp waf/perl5-5.40.2.tar.gz waf/openssl-3.5.9.tar.gz /usr/local/src/openresty-deps-build/
cd /usr/local/src/openresty-deps-build
tar --no-same-owner -xzf perl5-5.40.2.tar.gz
cd perl5-5.40.2
sh Configure -des -Dprefix=/opt/openresty-deps/perl-5.40.2
make -j2
make install
/opt/openresty-deps/perl-5.40.2/bin/perl -MIPC::Cmd -e 'print "IPC::Cmd OK\n"'
cd /usr/local/src/openresty-deps-build
tar --no-same-owner -xzf openssl-3.5.9.tar.gz
cd openssl-3.5.9
/opt/openresty-deps/perl-5.40.2/bin/perl ./Configure linux-x86_64 --prefix=/opt/openresty-deps/openssl-3.5.9 --openssldir=/opt/openresty-deps/openssl-3.5.9/ssl --libdir=lib shared no-tests
make -j2
make install_sw
nm -D --defined-only /opt/openresty-deps/openssl-3.5.9/lib/libssl.so.3 | grep -w SSL_CTX_set_options
```

需要预先准备 GCC、make、binutils 和可用的系统软件源。以上不替换系统 Perl 或 OpenSSL。执行完成后回到安装包根目录，填好角色配置，再执行 `./install.sh --role master` 或 `./install.sh --role node`。默认 Nginx 模板需要 80 端口；不要在已有 Nginx 的主机上直接套用默认配置。

不注入环境凭据的交付包使用 `./scripts/build_release.sh --template-only` 生成，安装前必须填写角色模板。

解压发布包后，先检查对应角色模板中的连接信息：

```bash
tar -xzf zhongkui-waf-master-3.0.0.tar.gz
cd zhongkui-waf-master-3.0.0
```

安装时脚本会复制角色模板为 `conf/system.json`，并根据参数覆盖本机 Redis/MySQL 的连接信息。

## 4. 直接安装

解压后直接执行以下命令即可：

```bash
cd zhongkui-waf-node-3.0.0
chmod +x install.sh
sudo ./install.sh
```

Node 包自动识别角色。安装前在现有的 `conf/system-node.json` 填写 Redis 和 `master.openresty_release_url`（例如 `http://10.15.108.11:1226`）；无需另建文件或传安装参数。地址留空时 WAF 仍可安装，但执行器不会领取升级任务。

首次安装时，如果只希望 OpenResty 启动、暂不检测或拦截业务请求：

```bash
sudo ./install.sh --no-waf
```

此参数只关闭安装模板默认挂载的 WAF 请求钩子，保留集群心跳、规则同步和 Master 管理台。不接管已有 Nginx 主配置。之后要恢复全局防护，在 `/opt/openresty/nginx/conf/nginx.conf` 中把 `openresty-waf/waf-init.conf` 的 include 改回 `admin/conf/waf.conf`，先执行 `nginx -t`，再平滑重载。仅保护指定端口时，按 [Nginx 接入指南](NGINX_WAF_INTEGRATION.md) 配置。

安装 master：

```bash
sudo ./install.sh
```

本机 Redis：

```bash
sudo ./install.sh --role node --init-local-redis --redis-port 16381 --redis-password '<your-redis-password>'
```

本机 MySQL 和 Redis：

```bash
sudo ./install.sh --role master --init-local-mysql --mysql-user zhongkui --mysql-password '<your-mysql-password>' --init-local-redis --redis-port 16381 --redis-password '<your-redis-password>'
```

密码直接写在命令中，方便复制部署。角色统一使用 `--role master` 或 `--role node`。

如果需要清理重装或保留现网配置，再使用 `--fresh` 等高级参数。

## 5. 已运行服务器升级

不要在已经运行的服务器上重复执行 `install.sh`。解压对应角色包后，执行：

```bash
sudo ./upgrade.sh --role master
# node 包内执行：sudo ./upgrade.sh --role node
```

脚本会备份旧项目目录，替换代码并保留本机 `conf/system.json`、全局规则、站点配置、证书配置和本地 `admin` 密码。只有 `nginx -t` 通过才会 reload；验证失败会自动回滚。

## 6. 高级安装命令

外部 MySQL、外部 Redis：

```bash
sudo ./install.sh --role master
```

本机 Redis：

```bash
sudo ./install.sh --role node \
  --init-local-redis \
  --redis-port 16381 \
  --redis-password '<strong-random-password>' \
  --redis-db 0
```

本机 MySQL 和 Redis 的 master：

```bash
sudo ./install.sh --role master \
  --init-local-mysql \
  --mysql-user zhongkui \
  --mysql-password '<strong-random-password>' \
  --init-local-redis \
  --redis-port 16381 \
  --redis-password '<strong-random-password>' \
  --redis-db 0
```

启用本机初始化时，必须显式提供对应密码；不启用本机初始化时，脚本不会要求命令行密码，连接信息由模板配置提供。

## 6. 发布前检查

1. 确认版本号与 README、变更记录一致。
2. 确认角色模板中的地址、账号和密码符合目标环境。
3. 确认 `ssh`、`conf/system.json` 和 `.git` 不在压缩包内。
4. 使用 SHA256 校验包完整性。
5. 在测试机执行 `nginx -t` 和安装后检查脚本。
6. 生产发布前备份 `conf/system.json`、`conf/global.json`、规则文件、MySQL 和 Redis 数据。

完整上线验收见 [RELEASE_CHECKLIST.md](./RELEASE_CHECKLIST.md)，升级和回滚见 [DEPLOY_UPGRADE_GUIDE.md](./DEPLOY_UPGRADE_GUIDE.md)。
