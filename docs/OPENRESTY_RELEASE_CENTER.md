# OpenResty 发布中心

- 此功能只升级 Node，不升级 Master。版本由 Master 登记；上线前在测试集群验证逐台切换和失败回滚。
- 和程序发布一样使用集群 Redis 下发，不需要开放新的 HTTP 或 HTTPS 任务接口。任务可触发本机切换，Redis 必须保持私网访问并限制凭据使用范围。
- 在 Master 初始化网页上传目录。先确认实际 OpenResty worker 用户，以下以 `webuser` 为例：

```bash
# 上传暂存区不是发布目录；worker 只能写 web 子目录。
sudo install -d -m 0711 -o root -g root /opt/openresty/zhongkui-openresty-uploads
sudo install -d -m 0700 -o webuser /opt/openresty/zhongkui-openresty-uploads/web
```

- 网页上传官方源码包与签名，记下页面返回的上传编号。上传只暂存，不会出现在版本下拉框。暂存最多 20 份，处理后由运维清理对应编号目录。
- 在 Master 上由 root 将官方签名公钥放进专用的 `/etc/zhongkui-openresty/official-signing.gpg`，公钥指纹需要通过官方发布渠道独立核对。用以下命令验签登记，同一版本不允许覆盖：

```bash
# 填入本次上传显示的真实版本及编号。
VERSION=1.31.9.1
read -rp '上传编号: ' UPLOAD_ID
[[ "$UPLOAD_ID" =~ ^[a-f0-9]{32}$ ]] &&
  STAGE="/opt/openresty/zhongkui-openresty-uploads/web/$UPLOAD_ID" &&
  sudo bash register_openresty_release.sh "$VERSION" "$STAGE/source.tar.gz" "$STAGE/source.tar.gz.asc"
```
- Node 包自带升级执行器。在原有 `conf/system-node.json` 中填写 `master.openresty_release_url`（例如 `http://10.15.108.11:1226`），然后运行 `./install.sh`。安装器识别节点 IP，用新 Nginx 的监听端口做本机探测，并自动生成 root 管理的执行器配置。不会使用 Redis 地址推测 Master，也不会从任务中读取可变下载地址。
- 已运行的 Node 不用重装：先确认运行中的 WAF 已包含 OpenResty 任务轮询，再从 Node 包执行 `sudo ./scripts/upgrade/enable_openresty_worker.sh /etc/zhongkui-openresty/node.conf`。执行器需有 Python 3 和编译工具。启用只开始轮询，不创建升级任务。Node 从 Master 下载已登记的官方源码并验证 SHA-256。
- 在发布中心选版本，用与 WAF 发布一致的弹窗勾选节点，可指定灰度。点击「升级」并确认维护窗口后，准备完成的节点按顺序自动切换，验活通过就记成功，才放行下一台。无需逐台确认摘流和恢复。平台不操作负载均衡；如需摘流或恢复，应在平台外安排。旧计划不会自动切换。
- 节点弹窗显示目标版本对应的升级资格。只允许选择近期预检通过且当前运行版本已上报、与目标不同的在线节点；全选仅包含这些节点。执行器未启用、缺工具、空间不足、启动或业务预检失败的节点会显示原因。创建计划时 Master 会再次核对；实际编译仍可能发现新版本不兼容。
- 回报先保存到本机 `/var/lib/zhongkui-openresty/report`，由 Node 轮询带回 Redis。Master 定时检查超时状态。待核实的任务不能自动重试；检查本机日志和实际运行版本后再处理。不要删除本机回滚标记来强行继续。

同一时间只允许一个尚未结束的 OpenResty 计划，不与现有程序或 GeoIP 发布同时操作。失败或待核实时，先登录节点核对是否还有升级进程、实际版本和业务状态，再点「结束计划」；它不执行回滚，也不覆盖失败记录。已有准备任务可能收到刚发出的准备指令，但结束后不能再放行切换。新版切换前保留旧运行目录；已版本化的安装回滚时恢复原链接和 systemd 配置。完整审计尚未接入。新版本仍需验证其模块与目标系统兼容。
