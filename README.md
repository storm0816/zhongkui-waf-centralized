# 钟馗 WAF

**当前版本：V3.0.0**

钟馗 WAF 基于 OpenResty，在 Nginx 层检测和拦截 Web 请求，并提供规则管理、攻击日志、流量统计和集群发布。支持单机，也支持由 Master 统一管理多台防护 Node。

## 快速开始

**先决定 WAF 保护哪些端口。** 安装模板默认在 Nginx 的 `http` 层启用请求钩子，会作用于该配置下的所有业务端口。只保护某个端口时，按 [Nginx 接入指南](./docs/NGINX_WAF_INTEGRATION.md) 配置指定的 `server`，不要直接覆盖现网配置。

### 首次安装

V3.0.0 只提供两个角色包。使用对应环境的包，先核对 SHA-256，并确认连接配置属于目标环境。

| 角色 | 安装包 | 安装前核对 |
| --- | --- | --- |
| Master | `zhongkui-waf-master-3.0.0.tar.gz` | `conf/system-master.json` 中的 MySQL 和 Redis；默认管理端口为 `1226` |
| Node | `zhongkui-waf-node-3.0.0.tar.gz` | `conf/system-node.json` 中的 Redis，以及 OpenResty 发布所用的 `master.openresty_release_url`；Node 不需要 MySQL |

解压对应安装包，在解压目录中执行同一条命令；脚本自动识别角色：

```bash
sudo ./install.sh
```

- **Rocky Linux 9** 使用系统构建依赖；**CentOS 7** 自动安装或复用独立 Perl 和 OpenSSL，不替换系统库。
- Node 包自带 OpenResty 升级执行器。已配置 Master 地址时，安装器自动生成 root 管理的执行器配置并启用轮询，不需要手写第二份配置。地址留空时 WAF 仍可安装，但不会领取 OpenResty 升级任务。
- 默认不会在本机安装 MySQL 或 Redis。需要本机初始化、指定端口或无人值守安装时，见 [安装包与发布流程](./docs/INSTALL_PACKAGING.md)。
- 首次安装暂不对业务流量启用 WAF 时，使用 `sudo ./install.sh --no-waf`；节点仍可加入集群，Master 管理台仍可用。
- **已有运行中的 OpenResty 不用 `install.sh` 或 `--fresh` 重装。** 先看 [升级与部署手册](./docs/DEPLOY_UPGRADE_GUIDE.md)。

### 安装后检查

```bash
sudo /opt/openresty/nginx/sbin/nginx -t
systemctl is-active openresty
/opt/openresty/nginx/sbin/nginx -v
```

实际登录 Master 管理台，核对 Node 心跳、规则同步和业务响应。管理台仅对可信运维网络开放；首次登录请按 [账号与权限指南](./docs/ACCESS_CONTROL.md) 完成改密及 MFA 设置。

WAF 主目录为 `/opt/openresty/zhongkui-waf/`，运行配置为其下的 `conf/system.json`。Nginx 主配置是 `/opt/openresty/nginx/conf/nginx.conf`；实际二进制在 `/opt/openresty-releases/<版本>/`，由 `/opt/openresty-current` 指向。其他新增文件、服务和可选依赖见 [安装文件清单](./docs/INSTALL_FILESYSTEM.md)。

## 发布中心

在「集群与大屏 → 发布中心」选择对应类型。三种发布互相独立，不要混在同一批维护中操作。

| 发布类型 | 更新什么 | 怎么发布 |
| --- | --- | --- |
| [WAF 程序](./docs/PROGRAM_RELEASE_CENTER.md) | WAF 代码，不切换 OpenResty 二进制 | 先更新 Master，再创建当前 WAF 版本的快照。建议先灰度一台 Node，成功后再继续。 |
| [GeoIP 数据](./docs/GEOIP_RELEASE_CENTER.md) | MMDB 地域库，不更新 WAF 程序 | 创建 GeoIP 快照，独立发布到所选节点。 |
| [OpenResty](./docs/OPENRESTY_RELEASE_CENTER.md) | Node 的 OpenResty 运行版本，不升级 Master | 上传并验签登记官方源码，选择预检通过的 Node。每台切换并探测成功后才放行下一台。失败会暂停后续切换，已开始切换的节点会尝试恢复原版本。 |

WAF 程序发布不会给老 Node 自动安装 root 管理的 OpenResty 执行器。已有节点缺少执行器时，按 [OpenResty 发布指南](./docs/OPENRESTY_RELEASE_CENTER.md) 单独启用。发布中心不控制负载均衡；需要摘流和恢复时，由运维安排。发布后同时核对**发布记录**和**当前版本**，新发布成功不会改写过去的失败记录。

## 运行模式

| 模式 | 职责 |
| --- | --- |
| 单机 | 本机执行防护、管理规则并写入本机配置指定的数据服务，不依赖集群发布。 |
| 集群 Master | 管理规则和发布计划，从 Redis 汇总数据到 MySQL。已发布的 MySQL 规则快照是集群规则的权威版本。 |
| 集群 Node | 本机防护，校验并应用 Redis 规则快照，上报版本、心跳和同步状态，不直接汇总写 MySQL。 |

在集群模式下应通过管理台修改规则。直接编辑 Master 的集群规则文件，可能被最近已发布的快照覆盖。Node 会保留最后一次有效规则；Redis 故障时优先保证业务请求继续处理，攻击明细缓冲满后丢弃新记录，不等待 Redis、不回写磁盘。详见 [集群模式](./docs/CLUSTER_MODE.md) 和 [规则同步](./docs/CLUSTER_RULE_RELEASE.md)。

部署在负载均衡或反向代理后时，只允许可信代理转发到 WAF，并由代理覆盖客户端来源头。不要允许公网请求绕过代理直接向 WAF 提交这些头，否则来源 IP 和封禁判断可能不准确。

## 功能入口

- **防护策略**：IP 黑白名单支持全局和精确域名范围。规则例外按域名、方法、路径和检测模块定向放行，不关闭全局防护。业务屏蔽匹配指定域名的 GET 参数，返回友好 `403`，不自动封禁 IP。见 [域名子黑白名单](./docs/DOMAIN_IP_POLICY.md)。
- **Bot 管理**：反爬虫、User-Agent 规则、Bot 陷阱、`robots.txt` 各有用途；`robots.txt` 不能替代拦截。见 [反爬虫与爬虫公约](./docs/CRAWLER_PROTECTION.md)。
- **安全运营**：攻击事件、IP 封禁、敏感数据发现、归档日志及钉钉发送记录。敏感数据发现只记录脱敏样例，不改写响应。封禁通报可按域名配置汇总时间和通知人；减少的是通知，不是封禁。见 [日志归档](./docs/ATTACK_LOG_RETENTION.md)。
- **流量统计**：PV 是请求量，UV 按来源 IP 跨节点去重估算；近 24 小时攻击请求来自攻击日志，不等于封禁次数。
- **用户与权限**：本地账号、LDAP、角色权限、MFA、会话和审计。见 [账号与权限指南](./docs/ACCESS_CONTROL.md)。

## 构建与维护

生成不含环境凭据的安装包：

```bash
bash scripts/build_release.sh --template-only
```

输出在 `dist/`，每个压缩包都有同名 `.sha256` 文件。旧产物在 `dist/history/`。需要预置环境配置的一键交付包时，按 [打包文档](./docs/INSTALL_PACKAGING.md) 选择对应环境的配置，不要混用测试包和生产包。

更多文档见 **[文档索引](./docs/README.md)**。上线前使用 [发布验收清单](./docs/RELEASE_CHECKLIST.md)，项目结构和维护规则见 [项目基线](./docs/PROJECT_BASELINE.md)。
