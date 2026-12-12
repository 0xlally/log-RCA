# log-RCA

基于 Wazuh 的 Linux 日志调查服务。Wazuh 负责采集、告警、检索和展示。调查 Agent 回查原始记录，调用 DeepSeek 选择补查工具，在原生看板上给出时间线、待证假设和下一步建议。

[需求与架构图](大模型日志检测与RCA需求访谈.md) · [部署和验收](investigation/lab/README.md) · [API 与数据边界](investigation/README.md) · [Windows 试点设计](Wazuh可疑登录PoC落地方案.md)

## 试点范围

| 触发事件 | 自动回查 |
| --- | --- |
| SSH 多次失败后成功 | 同一主机、同一账号，默认在成功前 10 分钟内至少 5 条失败 |
| 新建账号 | 截至调查时已入库的后续活动，最多观察创建后 24 小时 |
| 加入 sudo 或 wheel 组 | 创建记录、近期登录和权限使用，保留日志中可见的变更人 |
| sudo 到 root | 原账号的创建记录、登录及授权时间线 |
| 敏感配置变更 | 同主机同一路径近 24 小时的变更记录 |
| Agent 断连或停止 | 断连前 24 小时的最近归档和采集状态事件 |

调查结果供人工复核。未接入的设备列作补查建议。模型不可用时保留规则结果，不执行自动处置。

## 快速开始

在专用 Linux 实验机上按[部署说明](investigation/lab/README.md)准备依赖和密钥。仅运行标准库测试可执行以下命令。

```sh
cd investigation
python3 -m unittest discover -s tests -v
```

看板为 **Linux 系统异常调查**。按账号或 case_id 筛选，查看最近一条调查的事件顺序，在 Discover 展开记录核对原始证据。图中的连线仅表示时间先后。
