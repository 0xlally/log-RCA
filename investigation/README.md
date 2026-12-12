# 调查服务与 API

Python 3.11+ 标准库服务，单进程 SQLite 队列，适用于单个受信任的 Wazuh 集群。实验环境见[部署说明](lab/README.md)。

## 接入

Wazuh Manager 通过 custom-login-triage 投递到 /api/wazuh/alerts，按规则 5715、40112、5902、2961、100210、100211、5402、5403、5407、550、553、554、504 和 506 预筛选，再检查解码字段。100210 和 100211 是本项目补充的 Linux 管理组变更规则。规则匹配不代表已确认违规。504 和 506 覆盖 Agent 断连或停止，单个业务日志文件静默尚需另行监测。

集成脚本使用 HTTPS 和实验 CA。请求失败后写入本地 spool，支持 --replay 重放。调查服务先持久化再异步处理，首次命中也补查一次以等待 Filebeat。按 case_id 更新 wazuh-investigations-1，写回失败的任务留在 outbox 重试。历史导入记录只读。

| 接口 | 用途 |
| --- | --- |
| GET /health | 存活检查 |
| POST /api/wazuh/alerts | 接收一条 Wazuh JSON 告警 |
| POST /api/events | 本地模式回放一条归档记录 |
| GET /api/cases | 最近 100 条调查、证据与建议 |
| POST /api/cases/{id}/retry | 发送空 JSON 对象重查本环境的调查，可能再次调用模型 |

所有 /api 请求使用 Authorization Bearer 认证。实验令牌在 lab/runtime/investigation-data/access-token。自部署可通过 API_TOKEN 或 DATA_DIR 下的 access-token 配置。API 包含原文，限有权限的内部人员访问。

## 调查和模型边界

1. BACKEND=indexer 时从 wazuh-archives-* 查询，限定 Agent 和时间。使用 INDEXER_URL、INDEXER_USER、INDEXER_PASSWORD、INDEXER_CA，按需覆盖 INDEXER_INDEX。每次最多取 1000 条，原始引用保存在 evidence。主查询使用 Manager 时间找候选，源日志有时区时按源时间排序，离线补传可能超出查询范围。
2. WINDOW_SECONDS 和 FAILURE_THRESHOLD 默认为 600 和 5。未达门槛的 SSH 登录不调用模型。创建记录回看 30 天，使用最近一次同名创建记录划分时间段，仍需人工核实 UID。新建账号的后续事件读取截至本轮已入库记录，后续可重查。
3. 启用模型时，服务只将预定义事件类型、相对秒数、计数、状态和候选检查项发送到 [DeepSeek 官方接口](https://api-docs.deepseek.com/)。DEEPSEEK_MODEL 默认 deepseek-flash，密钥读取 DEEPSEEK_KEY_FILE 或 DEEPSEEK_API_KEY。每轮使用 [JSON 输出](https://api-docs.deepseek.com/guides/json_mode)，最多 3 轮，预留总计 8192 Token，每轮最多生成 320 Token。
4. 工具只允许选择同账号历史登录、主机权限记录、配置变更和采集状态。参数由程序生成。agent_steps 记录调用顺序，tool_evidence 保存查询窗口与引用。模型只能选择预设假设、证据编号、风险优先级和补查项。ai_evidence 可与 graph.nodes 对照。原始字段、账号、主机名、IP、路径和命令不发给模型。
5. analysis_mode 为 rules 时使用规则，rules_fallback 表示模型调用失败或返回无效。优先级和模型建议保留各自字段。review 需人工复核，inconclusive 表示证据不足。没有自动处置或自动结案。

## 扩展设备

在 lab/runtime/devices.json 填入已接入 Wazuh 归档的设备，例如以下虚构配置。

```json
{
  "firewall": {"name": "实验防火墙", "agent_id": "009"},
  "gateway": {"name": "实验堡垒机", "agent_id": "010"}
}
```

支持 vpn、gateway、firewall、assets、windows、edr。通用适配器仅按 agent.id、data.srcip 和时间查询候选，最多 20 个来源地址、20 条结果。归档字段不符合约定时需要单独映射。入口 IP 不唯一，确认身份还要结合会话、目标地址、端口、时间和资产记录。recommendations 分别标明未接入、缺少关联地址、零匹配且覆盖未知、结果截断和查询失败。

## 独立调试

在本目录执行 python3 server.py，另一个终端运行 python3 demo.py 可回放合成 SSH 记录。默认监听 127.0.0.1:8080。deploy 下有 systemd 与 Nginx 样例。独立调试默认不写回 Wazuh，只有配置好索引权限后才启用 WAZUH_WRITEBACK=1。
