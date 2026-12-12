# Linux SSH 登录调查服务

Python 3.11+，运行时全部使用标准库。作为 Wazuh 的调查扩展，接收 JSON 告警，回查成功之前同一主机、同一账号的 SSH 失败记录，生成证据和下一步排查设备建议。结果展示复用 Wazuh Dashboard 原生 Discover、保存的搜索和看板。真实环境启动与访问入口见 [部署说明](lab/README.md)。

## 本机启动和回放

在 Linux 的 investigation 目录运行以下命令，可启动本地 API 调试模式。服务默认绑定 127.0.0.1:8080，首次自动生成 data/access-token。Wazuh 原生展示使用 lab 中的部署配置。

```sh
python3 server.py
```

另一个终端执行下面命令。它通过 HTTP 导入 5 条脱敏合成的失败事件，再推送成功告警、重复告警，以及另一台设备的正常成功事件。结果通过 GET /api/cases 查询。失败事件走本地归档导入 API，成功告警走与 Wazuh 一致的接收 API。

```sh
python3 demo.py
cat data/access-token
python3 -m unittest discover -s tests -v
```

每次回放使用新事件 ID。默认规则为 10 分钟、5 条失败，环境变量 WINDOW_SECONDS、FAILURE_THRESHOLD 可调整。RETRY_DELAYS 默认 5,15,30 秒，未达到门槛、查询失败或查询结果截断时依次重试。首次命中也补查一次，等待 Filebeat 完成批量索引。服务重启后恢复待处理任务。日志时间必须带时区，Wazuh 可按用户时区展示。

当前 Linux 实现使用 Wazuh JSON 外层 timestamp 作为查询时间轴。传统 syslog 的原文可能缺年份和时区，需核对 Wazuh 接收/分析时间与源设备时间的差值。试点保持主机时间同步，延迟较大或离线补传的日志需要进一步映射源事件时间后校准窗口。Agent ID 作为试点主机标识，服务按一个受信任的 Wazuh 集群和单团队运行。

## 接入真实 Wazuh

1. 在 Linux 试点主机安装 Wazuh Agent，按系统实际日志入口选 journald 或认证日志文件。确认 SSH 成功和失败事件均能到 Manager。Wazuh 自带 sshd 解码及登录规则。使用实际样例运行 wazuh-logtest 并检查 alerts.json 中的 decoder、data.dstuser、data.srcip、rule.groups 和 timestamp。可参考默认 5715 成功规则，子规则和自定义规则以实际输出为准。
2. 开启试点 Manager 原始事件 JSON 归档和 Filebeat archives 索引，确认 wazuh-archives-* 有未告警的相关日志。本服务按 Agent ID 和时间窗查询 Indexer，再在程序中识别 SSH 结果及区分账号。对日志量大的设备可能遇到 1000 条上限，界面明确标记 truncated，重试后可人工缩小调查范围。Indexer 地址、索引名和字段格式需要现场验证。
3. 配置 BACKEND=indexer，并填 INDEXER_URL=https://indexer-host:9200、INDEXER_USER、INDEXER_PASSWORD、INDEXER_CA（CA PEM 文件路径，可省略使用系统信任链）、INDEXER_INDEX=wazuh-archives-*。查询账号授予试点归档索引读取权限，服务校验 TLS 证书。PoC 的本地导入数据留在 SQLite，indexer 模式的历史查询直接使用远端索引。
4. 把 integrations/custom-login-triage 部署到 Manager 的 /var/ossec/integrations/custom-login-triage，设 root:wazuh 和 0750。在 /var/ossec/etc/login-triage.json 填下方配置，设 root:wazuh 和 0640。配置文件的令牌与服务一致，ca_file 指向调查服务 HTTPS 证书的 CA，agents 为允许的试点 Agent ID。

```json
{
  "url": "https://triage.example.internal/api/wazuh/alerts",
  "token": "替换为调查服务生成的访问令牌",
  "ca_file": "/var/ossec/etc/triage-ca.pem",
  "agents": ["001", "002"],
  "spool": "/var/ossec/queue/login-triage"
}
```

在 Manager ossec.conf 中加入集成配置，验证后应用。

```xml
<integration>
  <name>custom-login-triage</name>
  <group>authentication_success</group>
  <alert_format>json</alert_format>
</integration>
```

自定义脚本每次做两次短超时投递，失败写入本地 spool。可由 systemd timer 或现有调度器定期执行 `/var/ossec/integrations/custom-login-triage --replay`，每次最多重放 100 条。服务端在 SQLite 提交后返回 202，后台异步调查。
部署时先创建 spool 目录并给予实际运行集成脚本的 wazuh 用户写权限。真实归档可重复使用告警偏移 ID，服务使用 Manager、Agent、时间、位置和原始日志组合识别事件，防止不同记录被误合并。实际 SSH 集成需同时覆盖普通成功 5715 和升级告警 40112，参见 [真实环境部署说明](lab/README.md)。

## API

所有 /api 接口都要 `Authorization: Bearer <token>`，适用于内网单团队 PoC。默认监听回环地址，通过部署目录的 Nginx 示例提供 HTTPS。若使用 API_TOKEN 环境变量，长度至少 24 字符，由部署方分发给集成脚本。用户侧界面使用 Wazuh 自身的登录和索引权限。

| 接口 | 用途 |
| --- | --- |
| POST /api/wazuh/alerts | 一条 Wazuh JSON，识别 SSH 成功事件后创建调查，失败事件仅存本地记录 |
| POST /api/events | 一条 Wazuh JSON，导入本地回放记录 |
| GET /api/cases | 最近 100 条调查、证据及下一步建议 |
| POST /api/cases/{id}/retry | JSON 空对象，重新回查同一调查 |
| GET /health | 无鉴权的存活状态 |

## 推荐逻辑

命中后先核对目标设备的 sshd 认证记录，然后推荐同设备的 sudo、auditd 或 EDR 记录，以查看登录后活动。存在来源 IP 时，推荐先查事件时刻的资产或 VPN/跳板机会话映射，再决定来源设备。每项给出设备、日志类型、时间窗、关联字段及待验证问题。sudo/审计、资产、VPN 数据源在当前版本生成补查任务，接入状态标为待确认或待接入。SSH 历史查询已实现本地和 Indexer 两种后端。

结果区分 records_found、coverage_unknown、query_failed、truncated。未接入采集覆盖监控，因此零匹配一直标记覆盖未知。索引超时、分片失败或数据超过上限会保留补证状态。

## Linux 常驻部署

将此目录放到 /opt/login-investigation，创建系统用户 login-triage，并将 /var/lib/login-investigation 归该用户。使用 deploy/investigation.service，配置可放 /etc/login-investigation.env，限制文件权限。按实际域名和证书调整 deploy/nginx.conf。data 中有令牌和 SQLite 数据，需要按试点要求备份和清理，当前使用单进程 worker，适用于小规模 PoC。

## 实现范围和验证边界

Wazuh 提供日志采集、解码、基础规则、归档索引、Integrator 和用户界面。此项目实现告警回查、补证重试、设备和日志推荐、调查结果写回。已在 Docker Linux 环境使用专用 SSH 账号验证 Agent → Manager → Integrator → 调查服务 → Indexer 原始日志查询 → 调查结果索引，原生看板和保存的搜索已通过 API 创建并回读。13 项自动测试覆盖主机/账号/时间隔离、归档 ID 重复、关联事件副本、延迟归档、查询错误、HTTP 鉴权和写回失败重试。浏览器访问 Wazuh Dashboard 需要信任实验 CA。当前为内网 PoC，VPN 和资产台账仍以补查任务提供。

官方参考资料

- [Wazuh Integrator](https://documentation.wazuh.com/current/user-manual/manager/integration-with-external-apis.html)
- [Wazuh 原始事件归档](https://documentation.wazuh.com/current/user-manual/manager/event-logging.html)
- [Wazuh SSH 规则](https://github.com/wazuh/wazuh/blob/v4.14.11/ruleset/rules/0095-sshd_rules.xml)
