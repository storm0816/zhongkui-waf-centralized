# 钟馗 WAF 文档

## 安装与上线

- [快速部署](QUICK_DEPLOY.md)：首次安装 Master 或 Node，保留现有站点配置。
- [安装包与发布流程](INSTALL_PACKAGING.md)：打包、离线依赖、CentOS 7 兼容和安装参数。
- [安装前后系统文件清单](INSTALL_FILESYSTEM.md)：查找实际运行配置、服务和新增文件。
- [Nginx 接入指南](NGINX_WAF_INTEGRATION.md)：全局接入或仅保护指定端口。
- [升级与部署手册](DEPLOY_UPGRADE_GUIDE.md)：备份、升级方式、验收及回滚。
- [发布前验收清单](RELEASE_CHECKLIST.md)：上线前后核对项目。

## 集群与发布

- [集群模式](CLUSTER_MODE.md) · [规则快照与同步](CLUSTER_RULE_RELEASE.md)
- [WAF 程序发布](PROGRAM_RELEASE_CENTER.md) · [GeoIP 发布](GEOIP_RELEASE_CENTER.md)
- [OpenResty 发布](OPENRESTY_RELEASE_CENTER.md) · [OpenResty 手工升级与回滚](OPENRESTY_UPGRADE_OPERATIONS.md)

## 功能、权限与维护

- [域名子黑白名单](DOMAIN_IP_POLICY.md) · [反爬虫与爬虫公约](CRAWLER_PROTECTION.md)
- [日志归档](ATTACK_LOG_RETENTION.md) · [MySQL 位运算报错排查](troubleshooting/mysql-lshift-error.md)
- [管理台账号、LDAP 与 MFA](ACCESS_CONTROL.md)
- [本项目账号权限实现](IDENTITY_ACCESS_CONTROL_DESIGN.md) · [跨项目复用需求](ENTERPRISE_ACCESS_IMPLEMENTATION_REQUIREMENTS.md)
- [项目基线、代码入口及维护标准](PROJECT_BASELINE.md)
