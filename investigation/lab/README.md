# Linux 实验环境部署和验收

使用 Wazuh Docker 4.14.5 单节点、Python 3.11+、Docker Compose、Git、OpenSSL、python3-bcrypt 和 acl。Ubuntu 如有多个 Python 环境，建议使用 /usr/bin/python3。Windows 调试时 setup.py 使用 kali-linux WSL 提供 OpenSSL 和 bcrypt。

## 首次部署

从 investigation 目录执行。准备好可用的宿主机端口，调查服务默认 8080，通过 RCA_PORT 指定后写入本机生成的 Compose 文件。下例使用 18480。Dashboard 固定为 8443，两者只绑定服务器回环地址。管理员初始开发密码见本机生成的 lab/runtime/credentials.json，开发配置仅用于隔离实验。

```sh
umask 077
RCA_PORT=18480 /usr/bin/python3 lab/setup.py
/usr/bin/python3 -c 'from getpass import getpass; from pathlib import Path; Path("lab/runtime/deepseek.key").write_text(getpass("DeepSeek key: ").strip())'
docker compose -f lab/runtime/compose.json build ssh-endpoint
docker compose -f lab/runtime/compose.json up -d
/usr/bin/python3 lab/bootstrap.py
/usr/bin/python3 lab/dashboard.py
```

setup 生成实验 CA、服务证书、专用账号以及只读挂载。密钥文件权限为 0600，留空可用纯规则模式。轮换时就地重写密钥文件，下次调查重新读取。不要把密钥作为命令行参数、截图或提交内容。首次启动需要等待 Indexer 和 Dashboard 就绪。若看板尚未就绪，待 /api/status 可用后重跑 dashboard.py。

bootstrap 负责部署解码器、规则、Integrator，开启 archives 索引，配置调查用户的归档读权限和结果索引读写权限。它只适用于本实验栈，会按生成的配置更新实验 Manager。生产接入前单独评估原始日志留存、数据出境、证书和用户权限。

## 打开原生看板

远程访问使用 SSH 转发，在自己电脑运行以下命令，把 user@server 换成服务器账号和地址。

```sh
ssh -N -L 127.0.0.1:18443:127.0.0.1:8443 user@server
```

核实并信任本实验 CA 后，打开 [Linux 系统异常调查](https://localhost:18443/app/dashboards#/view/login-triage)。CA 公钥证书位于 lab/runtime/stack/config/wazuh_indexer_ssl_certs/root-ca.pem。仅在服务器本机访问时端口为 8443。看板默认最近 24 小时。按 case_id 筛选可以锁定单条调查。上方 Vega 图最多展示 6 组节点，相邻重复事件合并，完整关系保存在 graph 里。

## 验收

```sh
/usr/bin/python3 -m unittest discover -s tests -v
/usr/bin/python3 lab/exercise.py --require-ai
```

exercise 在 ssh-endpoint 中通过 logger 写入带随机测试用户名的合成认证日志，并在 /opt/rca-fixture 下实际新增测试文件。脚本不会创建系统账号或授予权限。真实 Agent、Manager、Integrator、Indexer、DeepSeek 和看板对象 API 参与联调。启用模型会产生调用费用。没有密钥时去掉 --require-ai。

脚本核验 5 条调查、登录失败计数、关联证据引用、模型选取的工具和结果索引的更新时间。验证摘要保存在 lab/runtime/last-verification.json。断连与停止另有自动化测试。测试主机监控 /var/log/auth.log、/etc/ssh 和实验目录，其他配置文件需在目标 Agent 启用对应的文件完整性监控。

## 日常维护

```sh
docker compose -f lab/runtime/compose.json ps
docker compose -f lab/runtime/compose.json exec wazuh.manager /var/ossec/bin/agent_control -l
docker compose -f lab/runtime/compose.json logs --tail 40 investigation
docker compose -f lab/runtime/compose.json exec -u wazuh wazuh.manager /var/ossec/integrations/custom-login-triage --replay
```

修改设备映射后重建调查容器以重新挂载文件。更新规则后重跑 bootstrap.py。调整结果字段后重跑 dashboard.py，该脚本更新实验看板和已有索引映射。日常停止用 docker compose -f lab/runtime/compose.json stop，恢复用 up -d。保留 lab/runtime 和 Docker 命名卷。

如需从旧实验环境导入已完成的调查，先停调查容器，在 investigation 目录执行 python3 lab/import_history.py /path/to/sqlite-backup.db，再启动调查容器。导入幂等，历史报告保留原归档引用和嵌入证据，不能在新环境按旧 Agent 编号重查。
