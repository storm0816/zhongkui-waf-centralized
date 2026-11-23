# Nginx 如何接入钟馗 WAF

> 先决定保护范围，再修改配置。修改前备份现有 `nginx.conf`；示例只用于对照合并，**不要直接覆盖生产配置**。

## 选择接入范围

| 需求 | 请求钩子位置 | 参考文件 |
|---|---|---|
| 当前安装包默认方式：保护 `http` 下全部业务 `server` / 端口 | `http` 层 | [`waf/nginx.conf.default`](../waf/nginx.conf.default) |
| 只保护特定端口或站点 | 指定的 `server` 内 | [`openresty-waf/nginx-example.conf`](../openresty-waf/nginx-example.conf) |

无论选哪一种，`lua_shared_dict`、`lua_package_path`、`init_by_lua_file` 和 `init_worker_by_lua_file` 都放在 `http` 层，且只配置一次。`access_by_lua_file`、`body_filter_by_lua_file`、`header_filter_by_lua_file` 和 `log_by_lua_file` 是请求钩子；不要同时在 `http` 和目标 `server` 重复配置。已有同名指令或共享字典时逐项合并，不要重复添加。

当前默认安装模板中，Node 的 `http` 引用 `admin/conf/waf.conf` 与 `admin/conf/sites.conf`；Master 在两者之间还引用 `admin/conf/admin.conf`。**`waf.conf` 已包含上述四个请求钩子**，不是仅有初始化配置。

## 仅保护指定端口

1. 对照 [`openresty-waf/waf-init.conf`](../openresty-waf/waf-init.conf)，在现有 `http {}` 内加入初始化配置，或引用该文件。确认路径、共享字典大小及现有指令不冲突。
2. 如果现网 `http {}` 已引用 `admin/conf/waf.conf`，必须移除这条引用，改用仅含初始化指令的 `waf-init.conf`；否则四个全局请求钩子仍会让其他端口经过 WAF。保留原有 `sites.conf`，Master 还要保留 `admin.conf`，并核对其中各 `server` 的配置。
3. 仅在需要保护的 `server { listen 目标端口; ... }` 中引用 [`openresty-waf/waf-request.conf`](../openresty-waf/waf-request.conf)，或逐项加入其中的四个钩子。不需要保护的 `server` 不引用它。
4. 保留原有 `server_name`、`location`、代理、证书、日志、鉴权和管理后台配置；检查 `admin/conf/sites.conf` 中是否已有相同监听端口或钩子。完整结构见 [`openresty-waf/nginx-example.conf`](../openresty-waf/nginx-example.conf)。
5. 执行 `/opt/openresty/nginx/sbin/nginx -t`；通过后再执行 `/opt/openresty/nginx/sbin/nginx -s reload`。分别访问受保护端口和未受保护端口验证实际效果。测试拦截规则前先确认测试请求不会影响真实用户。

示意：

```nginx
http {
    include /opt/openresty/nginx/conf/waf-init.conf;

    server {
        listen 30080;
        server_name protected.example.com;
        include /opt/openresty/nginx/conf/waf-request.conf;
        # 保留原有 location / proxy_pass 等业务配置
    }

    server {
        listen 8080;
        server_name unprotected.example.com;
        # 不引用 waf-request.conf；保留原业务配置
    }
}
```

上面的 `waf-init.conf` 和 `waf-request.conf` 路径是部署目标路径；项目源码位于 [`openresty-waf/`](../openresty-waf/)。若没有将这两个文件部署到 `/opt/openresty/nginx/conf/`，应改用实际绝对路径。`listen`、域名和上游地址均须按现场替换。

## 默认全局方式

安装脚本使用 [`waf/nginx.conf.default`](../waf/nginx.conf.default) 生成默认配置；它在 `http` 层引用 [`admin/conf/waf.conf`](../admin/conf/waf.conf)，该文件同时包含初始化指令和四个请求钩子。若需保留此方式，不要再在各 `server` 引入 `waf-request.conf`。调整现网配置时同样先备份、执行 `nginx -t`，通过后才重载。

示意（与安装模板的 include 关系一致；其余 Nginx 配置省略）：

```nginx
http {
    # waf.conf 内含初始化指令及四个请求钩子，作用于下方业务 server。
    include /opt/openresty/zhongkui-waf/admin/conf/waf.conf;
    # 仅 Master 需要；Node 不引用。
    # include /opt/openresty/zhongkui-waf/admin/conf/admin.conf;
    include /opt/openresty/zhongkui-waf/admin/conf/sites.conf;

    server {
        listen 80;
        server_name site-a.example.com;
        # 保留原有 location 等业务配置；不要重复引用 waf-request.conf。
    }

    server {
        listen 8080;
        server_name site-b.example.com;
        # 同样继承 http 层的 WAF 请求钩子。
    }
}
```

Node 默认在 `http` 中引用两个文件，Master 引用三个文件。`sites.conf` 中的业务 `server` 继承 `waf.conf` 中的全局钩子；不要再手动添加四个钩子。完整默认配置仍以 [`waf/nginx.conf.default`](../waf/nginx.conf.default) 为准。

`openresty-waf/waf-original.conf.reference` 是全局配置参考，不是要覆盖生产配置的安装模板。现有安装/升级流程不会自动切换上述两种接入方式；选择仅指定端口时，须人工核对并调整目标机器的 Nginx 配置。
