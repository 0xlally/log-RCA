# 真实 Wazuh SSH 联调环境

使用 Wazuh 官方 Docker 4.14.5 单节点配置，部署 Manager、Indexer 和 Dashboard。独立 Ubuntu 容器运行 OpenSSH、rsyslog 和 Wazuh Agent。另一个客户端容器用专用 poclogin 账号产生 5 次失败登录及一次成功登录，日志由 sshd 实际产生，经 Agent 上报。

```mermaid
flowchart LR
  C[SSH 测试客户端] -->|实际认证| S[Linux SSH 主机]
  S -->|rsyslog 写 auth.log| A[Wazuh Agent]
  A --> M[Wazuh Manager]
  M -->|Integrator HTTPS| T[调查服务]
  M -->|Filebeat 归档| I[Wazuh Indexer]
  T -->|只读查询原始事件| I
  T -->|写入调查结果索引| I
  I --> U[Wazuh Dashboard 原生看板与 Discover]
```

## 准备和启动

需要 Docker Compose、Git、Python 3、OpenSSL 和用于生成密码哈希的 python3-bcrypt。本机的 setup.py 在 Windows 调用 kali-linux WSL 的 OpenSSL/bcrypt。在 Linux 可直接运行，Docker 命令需要当前用户有权限。所有运行文件生成在 runtime，已加入 Git 忽略。

从 investigation 目录执行。首次会下载官方配置并生成独立 CA、服务证书和随机密码。容器端口中只有调查台 8080 和原生 Wazuh Dashboard 8443 映射到宿主机回环地址。SSH 测试、Manager 和 Indexer 位于专用 Docker 网络。

```sh
python3 lab/setup.py
docker compose -f lab/runtime/compose.json build ssh-endpoint
docker compose -f lab/runtime/compose.json up -d
python3 lab/bootstrap.py
python3 lab/dashboard.py
```

bootstrap 在 Indexer 就绪后创建 triage_reader 只读归档用户，并部署 Wazuh 集成脚本及开启 Filebeat archives。查询连接和告警推送均验证实验 CA。bootstrap 可重跑，容器卷保存日志与索引。若此前用 server.py 启动了 8080 上的本地回放服务，先终止该进程再启动容器服务。

联调覆盖普通 SSH 成功规则 5715 和 Wazuh 升级后的「多次失败后成功」规则 40112。集成配置显式包含这两个规则，避免升级告警的分组变化导致漏推送。Manager 的失败推送目录由 bootstrap 创建并设为 wazuh 用户可写。Agent 的注册配置保存在独立命名卷，重建测试容器可继续使用。

官方容器的持久化 Manager 配置可能保留旧内容。bootstrap 会比较生成配置与容器中的实际配置，有变化时应用并重启 Manager，再等待 Agent 恢复连接。修改本实验的集成配置后执行 setup.py 和 bootstrap.py，可确认实际运行文件也已更新。

## 运行真实 SSH 用例

先确认 Agent 已连接。exercise 脚本只连接这套环境的 ssh-endpoint，使用专用测试账号，最终将 Indexer 证据引用、规则 ID、Agent ID 和调查建议写入 runtime/last-verification.json。

连续执行测试时，10 分钟窗口会包含先前轮次的失败记录。验证文件同时记录本轮 run_failure_count 和查询窗口总量 failure_count，便于核对本轮确实产生了 5 条失败。

```sh
docker compose -f lab/runtime/compose.json exec wazuh.manager /var/ossec/bin/agent_control -l
python3 lab/exercise.py
```

在 Wazuh Dashboard 打开 https://localhost:8443/app/dashboards#/view/login-triage 查看「可疑 SSH 登录调查」，或进入 Discover 打开已保存的「SSH 登录调查与下一步建议」。开发环境默认账号密码为 admin / 123456，当前配置保存在 runtime/credentials.json。已有环境可运行 `python3 lab/set_admin_password.py` 应用该开发密码。该 Dashboard 使用实验 CA，浏览器需信任该 CA。展开文档可查看 evidence 原始证据、Indexer 文档引用和 recommendations 补查步骤。服务的 8080 端口供集成/API 联调，访问令牌在 runtime/investigation-data/access-token。

原始认证日志仍使用 wazuh-archives-*。调查结果写入专用 wazuh-investigations-1，按 case_id 更新同一文档。调查进程对原始日志只有读权限，对专用结果索引有写权限。写回任务与调查结果在同一 SQLite 事务中持久化，Indexer 暂时不可用时保留任务并重试。exercise 会核对原始事件引用和结果索引文档均存在后才判定通过。

## 运维检查

```sh
docker compose -f lab/runtime/compose.json ps
docker compose -f lab/runtime/compose.json logs --tail 80 investigation wazuh.manager
docker compose -f lab/runtime/compose.json exec ssh-endpoint tail -n 40 /var/log/auth.log
docker compose -f lab/runtime/compose.json exec wazuh.manager tail -n 20 /var/ossec/logs/alerts/alerts.json
docker compose -f lab/runtime/compose.json exec wazuh.manager tail -n 20 /var/ossec/logs/archives/archives.json
```

停止时使用 `docker compose -f lab/runtime/compose.json stop`，恢复时使用 `up -d`。索引、Manager 日志、注册信息保存在 login-poc 命名卷中。试验主机重建时保留同名 Agent 的注册状态需核对，Agent 离线可用上述控制命令检查。失败推送保存在 Manager 的 queue/login-triage，可执行 Integrator 的 --replay 子命令补送。

实验配置为减少无关资源占用关闭该实验 Manager 的资产漏洞扫描、SCA 和文件扫描，保留日志解码和规则检测。首次运行需下载数 GB 镜像。整套环境使用专用账号和容器网络，网页是单团队 PoC 权限模型。VPN、来源设备资产映射和进程审计继续作为补查任务展示。
