# Wazuh SSH 登录调查扩展

基于 Wazuh 采集、检测和原生 Dashboard，补充 SSH 登录告警后的证据回查和下一步日志建议。

## 已实现

- 接收 Wazuh 的普通 SSH 成功告警和「多次失败后成功」升级告警。
- 从原始事件索引回查同主机、同账号的失败记录，保留证据引用。
- 推荐目标主机的认证与进程审计日志，以及来源设备或跳板机的补查方向。
- 将结果写入专用索引，在 Wazuh Discover 和原生看板中展示。
- 持久化任务、处理重复告警和归档延迟，失败写回自动重试。

## Linux 实验环境

需要 Docker Compose、Git、Python 3、OpenSSL 和 python3-bcrypt。Windows 上的脚本使用 kali-linux WSL 提供 OpenSSL 和 bcrypt。

```sh
cd investigation
python3 lab/setup.py
docker compose -f lab/runtime/compose.json build ssh-endpoint
docker compose -f lab/runtime/compose.json up -d
python3 lab/bootstrap.py
python3 lab/dashboard.py
python3 lab/exercise.py
```

开发环境的 Wazuh 管理员为 `admin / 123456`，网页地址为 https://localhost:8443/app/dashboards#/view/login-triage。实验 CA、服务密码、令牌、数据库和日志在本地生成并通过 Git 忽略规则排除。

真实 SSH 测试使用专用容器和账号，执行 5 次失败登录及一次成功登录，验证采集、告警、回查和调查结果写回。已验证 Linux 真实链路，单元测试覆盖归档去重、查询隔离、延迟补证和写回重试。

## 文档

- [部署与运行](investigation/lab/README.md)
- [调查服务和 API](investigation/README.md)
- [PoC 方案](Wazuh可疑登录PoC落地方案.md)
- [需求访谈](大模型日志检测与RCA需求访谈.md)

```sh
cd investigation
python3 -m unittest discover -s tests -v
```
