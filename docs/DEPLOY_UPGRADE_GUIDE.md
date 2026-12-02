# 升级与部署手册

## 先选升级类型

| 目标 | 使用方式 |
| --- | --- |
| 干净机器首次安装 Master 或 Node | [快速部署](QUICK_DEPLOY.md)，解压角色包后运行 `./install.sh` |
| 更新现有 Master 的 WAF 代码 | 解压 Master 包，从解压目录执行 `sudo ./upgrade.sh --role master` |
| 更新集群 Node 的 WAF 代码 | [WAF 程序发布中心](PROGRAM_RELEASE_CENTER.md)，先灰度一台 |
| 只更新 GeoIP 数据 | [GeoIP 发布中心](GEOIP_RELEASE_CENTER.md) |
| 只更新 Node 的 OpenResty | [OpenResty 发布中心](OPENRESTY_RELEASE_CENTER.md)，确认执行器预检通过 |
| 手工切换 OpenResty 或处理回滚 | [OpenResty 值班单](OPENRESTY_UPGRADE_OPERATIONS.md)，核对脚本适用范围 |

不要用 `install.sh` 或 `--fresh` 覆盖正在运行的环境。不在同一批维护中混做程序、规则、GeoIP 和 OpenResty 发布。Master 与 Node 滚动更新时允许暂时版本不同，完成后核对兼容性与同步结果。

## 升级前

1. 确认机器 IP、角色、实际运行的 WAF 和 OpenResty 版本、目标包校验值。确认没有执行中的发布。
2. 备份 `/opt/openresty/zhongkui-waf/`、Nginx 配置、站点配置、证书和本地规则；涉及 OpenResty 切换时保留现有版本目录。配置及备份可能含凭据，只允许授权人员读取。
3. 按环境的备份流程备份 MySQL，至少覆盖项目数据库的表结构与数据。确认项目账号具有当前版本所需的建表、加列和建索引权限。
4. 按环境策略核对 Redis 备份和恢复能力。重点确认规则快照、黑白名单和节点心跳能正常读写；不要为了升级执行 `FLUSHALL` 或重建历史键。
5. 确定维护窗口、业务探测地址和回滚负责人。有业务流量的节点先由运维安排摘流；发布中心不替你操作负载均衡。

## 升级后

```bash
sudo /opt/openresty/nginx/sbin/nginx -t
systemctl is-active openresty
/opt/openresty/nginx/sbin/nginx -v
```

- Master：实际登录管理台，查看发布记录、最新节点心跳、规则版本、黑白名单与 GeoIP 同步状态。
- Node：确认实际业务返回预期结果，配置探测地址要直连本机；核对 WAF 版本和 OpenResty 版本分别上报，避免把版本切换与代码升级混淆。
- 验证已启用的防护和日志链路。反爬虫按实际配置验收，核对 `robots.txt` 和限流动作，不把测试阈值带到生产。
- 看到 `nginx -t` 成功不代表业务或发布已成功。通过 [发布前验收清单](RELEASE_CHECKLIST.md) 后再扩大批次。

## 失败与回滚

- **WAF 代码**：先看升级脚本或任务日志是否已经自动恢复。若需手工恢复，使用本机本次任务记录的备份，恢复后校验配置、重载并复测。
- **OpenResty 运行时**：先确认实际正在运行的二进制和探测结果。自动回滚成功不必重复执行；人工回滚只使用本机本次备份。详细命令按 [OpenResty 值班单](OPENRESTY_UPGRADE_OPERATIONS.md)。
- **GeoIP**：校验失败先确认原 MMDB 是否保留或恢复，再考虑发布上一份已登记数据。
- 单台失败先停止扩大范围并保留错误记录。配置、代码、数据库回滚是不同操作，不要为了回退程序随意恢复整个数据库或清空缓存。
