# Wazuh 可疑登录 PoC 落地方案

## 一期范围

先选 **2～5 台 Windows 试点主机**，跑通「同一账号在同一台主机上短时间内多次登录失败，随后登录成功」。初始门槛建议设成 **10 分钟内至少 5 条失败记录，然后出现一次成功**，用历史样本再调。PoC 输出一张可人工复核的调查卡，包含为什么触发、原始证据、下一步查什么和数据缺口。是否接工单 API 取决于甲方能否提供测试工单权限，第一版也可以由内部页面展示。

**数据流**　Windows Security 日志 → Wazuh Agent → Wazuh Manager 解析和发告警 → 自定义集成转发成功事件 → 调查服务从 Wazuh Indexer 回查失败记录 → 命中后生成调查卡。

**环境假设**　以下配置按 Wazuh 4.14 系列的 Manager、Filebeat、Indexer 部署说明编写。先用试点 Agent 组或隔离实例确认实际审计策略、规则 ID、索引字段和转发结果。采集、检测和查证可在内网完成，LLM 是可选的报告生成环节。

## 1. 怎么采日志

| 数据 | 从哪里采 | 用来做什么 |
| --- | --- | --- |
| **必须接的 4624、4625** | 目标 Windows 主机的 Security 通道。确认 Windows 的 Audit Logon 成功和失败审计已开启。 | 4624 定位成功登录的时间、账号、主机和会话。4625 回查成功前是否存在连续失败。 |
| **有条件加的 4688、4672** | 同一台主机的 Security 通道。分别确认进程创建和特殊登录审计。 | 4688 查登录后的进程。4672 查这次会话是否分配了敏感权限。 |
| **按场景补接** | 域控认证日志、VPN 或跳板机的会话日志。 | 域账号可补查认证证据。来源像共享网关时可查当时是哪条会话。 |
| **Linux 扩展** | Wazuh Agent 接现有 sshd 认证日志，例如 journald 里的 SSH 服务或发行版写出的认证文件。每台主机选一个采集入口。 | 把 SSH 登录成功和失败映射到同一调查流程。需要查登录后做了什么时，再接已经启用的 sudo 或审计日志。 |

[Windows 登录审计](https://learn.microsoft.com/windows/security/threat-protection/auditing/audit-logon) · [进程事件 4688](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4688) · [特殊登录事件 4672](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4672) · [Wazuh journald 采集](https://documentation.wazuh.com/current/user-manual/capabilities/log-data-collection/journald.html)

Windows Agent 通常已有 Security 采集配置。**在隔离试点主机上检查并按需收窄已有条目**，保证同一通道的同一事件只采一次。以下是只采 4624 和 4625 的最小条目。启用 4688 或 4672 补证时，再把相应事件加入试点采集范围，或通过现有日志平台查询。现有生产采集配置按甲方变更流程管理。

~~~xml
<localfile>
  <location>Security</location>
  <log_format>eventchannel</log_format>
  <query>Event/System[EventID=4624 or EventID=4625]</query>
</localfile>
~~~

单机试点可改 Agent 的 ossec.conf。多台主机可用 Wazuh 的试点 Agent 组下发 agent.conf。配置后先用一条已知成功记录和一条已知失败记录核对 Windows 事件查看器、Wazuh 解码和索引是否都看得到。 [Windows 事件采集配置](https://documentation.wazuh.com/current/user-manual/capabilities/log-data-collection/configuration.html) · [集中下发配置](https://documentation.wazuh.com/current/user-manual/reference/centralized-configuration.html)

**保留原始事件。** Wazuh 的 wazuh-alerts-* 用来看已触发告警，wazuh-archives-* 可索引包括未触发告警在内的采集事件。在隔离 PoC Manager 的 ossec.conf 全局配置中开启 logall_json，在 Filebeat 的 Wazuh 模块中开启 archives.enabled，应用配置后确认索引里能查到试验时间窗的 4624 和 4625。归档开关覆盖该 Manager 接收的日志，若试点共用生产 Manager，可从甲方已有原始日志索引补查。试点可暂按 7 天留存估算，分别配置索引删除策略和 Manager 本地归档清理。 [Wazuh 原始事件归档](https://documentation.wazuh.com/current/user-manual/manager/event-logging.html) · [告警和归档索引](https://documentation.wazuh.com/current/user-manual/wazuh-indexer/wazuh-indexer-indices.html)

## 2. 怎么接告警并判断是否命中

### 接入 Wazuh 告警

1. **先验一条实际告警。** 用试点主机收集的原始样本检查 Wazuh 解码和最终规则。4.14.11 默认规则中的 60106 是成功事件的一个匹配入口，实际结果可能落在子规则，或者受自定义规则和告警级别门槛影响。用 wazuh-logtest 检查规则，再在 alerts.json 里确认实际生成的告警。
2. **配置 Integrator。** 下面按 authentication_success 组转发候选告警。对应的自定义脚本从 Integrator 传入的临时文件读 JSON，只转发试点主机的 4624。若甲方规则让目标样本落在其他组，按实测补对应规则 ID 或本地规则。先确认默认或现行告警级别门槛允许候选告警写出。
3. **服务收到后先保存再处理。** 薄转发脚本通过内网 HTTPS 将必要字段 POST 给调查服务。服务校验来源，持久化并返回接收结果，后台再跑查询。用 Manager 实例标识和 Wazuh 告警 ID 处理推送重试，用主机、通道、事件记录号和事件时间去重原始 Windows 事件。工单用案件 ID 做关联，重试更新同一张单。
4. **记录投递状态。** 对网络错误做有限重试，失败记录进入可重放列表。试点可用 alerts 索引核对推送是否漏送。日志查询身份只需访问试点数据，工单写入使用独立权限。

~~~xml
<integration>
  <name>custom-login-triage</name>
  <hook_url>https://triage.example.internal/v1/wazuh/alerts</hook_url>
  <group>authentication_success</group>
  <alert_format>json</alert_format>
</integration>
~~~

自定义脚本部署到 Manager 的 /var/ossec/integrations/custom-login-triage。它负责过滤、鉴权和发送，地址和鉴权配置按实际环境填写。 [Wazuh Integrator](https://documentation.wazuh.com/current/user-manual/manager/integration-with-external-apis.html#custom-integration) · [规则测试](https://documentation.wazuh.com/current/user-manual/ruleset/testing.html) · [告警级别门槛](https://documentation.wazuh.com/current/user-manual/manager/alert-management.html) · [4.14.11 Windows Security 规则](https://github.com/wazuh/wazuh/blob/v4.14.11/ruleset/rules/0580-win-security_rules.xml)

### 相关事件由调查服务按固定条件判断

接到 4624 后，以成功事件的 Windows 发生时间 T 为锚，在已配置的原始事件索引里查 [T−10 分钟, T) 之间的 4625。以**同一目标主机和同一规范化账号**关联，至少 5 条不重复的失败事件才生成可疑登录调查卡。初版可先限定成功事件的登录类型为 2（本机交互登录）或 10（远程交互登录）。失败事件的登录类型随审计记录保留，先使用实测样本确认关联逻辑。来源 IP 相同、不同、缺失分别标注，IP 用来辅助判断来源。

| 统一字段 | Windows 告警 JSON 的常见取值 |
| --- | --- |
| 事件时间与记录号 | data.win.system.systemTime、data.win.system.eventRecordID |
| 主机与通道 | 直采用 agent.id 关联主机，保留 data.win.system.computer、data.win.system.channel 便于核对。经集中转发时用原始事件计算机标识映射到目标主机。 |
| 事件类型与账号 | data.win.system.eventID、data.win.eventdata.targetUserName 和 targetDomainName。域内统一账号标识，本地同名账号按主机区分。 |
| 来源、失败原因、会话 | data.win.eventdata.ipAddress、logonType、status/subStatus、成功事件的 targetLogonId，按样本解析缺失值。 |
| 证据引用 | 告警 ID，原始索引和文档 ID，外加主机、通道、事件记录号及发生时间，供人回查。 |

归档文档的字段名、映射和时间格式以试点查询结果为准。保持事件时间和接收时间两个字段。遇到告警先到、归档后到的情况，允许按试点观测到的索引延迟短暂重查。对实时查询使用固定模板和受控参数。 [Windows 4624 字段](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624) · [Windows 4625 字段](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625)

## 3. 推荐下一步查什么

用条件表生成查询计划，先查最能确定当前问题的证据。每项记录**数据源、目标对象、时间窗、关联键、要回答的问题、查询状态和证据链接**。已接的来源可自动做只读查询并附结果，其余来源给出能交给值班员的补证任务。

| 什么时候推荐 | 去哪里查、用什么查 | 要回答的问题 |
| --- | --- | --- |
| **所有命中事件，先核对登录本身** | 目标主机 Security，T 前 10 分钟到 T，按主机和账号查 4625/4624。核对登录类型、失败原因、来源字段。 | 有多少次失败？最后是哪种登录成功？记录显示的是同一来源、不同来源，还是来源字段缺失？ |
| **进程或特殊登录审计已接** | 目标主机 Security，T 至 T 后 10 分钟。用 4624 的目标 Logon ID，在同主机上匹配 4688 中对应的创建者或目标主体会话，或匹配 4672 的会话。 | 成功后该会话运行了什么程序？系统有没有给这次会话分配敏感权限？ |
| **账号是域账号，域控日志已接** | 域控认证日志，先查 T 前后 5 分钟，按域和账号匹配，结合认证协议和可用的来源字段查 Kerberos 4768 或 NTLM 4776。 | 域侧是否有对应的认证记录？与目标主机看到的时间和账号是否吻合？ |
| **来源经过 VPN 或跳板机，并且有会话记录** | 在网关侧查 T 时刻覆盖该连接的会话，结合可用的源地址、账号、地址分配记录和目标主机。 | 当时哪个用户或会话使用了这个地址？能否确认目标主机看到的来源？ |

[进程会话字段](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4688) · [Kerberos 4768](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4768) · [NTLM 4776](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4776)

查询状态至少包含 **有匹配、覆盖正常且零匹配、时间窗未覆盖或覆盖未知、数据源未接入、查询失败**。只有已知对应主机和事件类型在目标时间有覆盖、索引也追上时，才写「零匹配」。覆盖用采集设置、接入起止、断连或索引延迟观测判断，无法确认就写「覆盖未知」。涉及 T 后 10 分钟的查询，如果窗口还没结束，先给出建议或标为「等待数据」，窗口结束后更新同一张卡。

**预期调查卡示例（虚构）**

> **10:14／WIN-23／CORP\alice／待核验**  
> 10:08 至 10:13 收到 5 条登录失败，10:14 出现 1 条远程交互登录成功。失败和成功记录显示同一源 IP。证据区列出 6 条原始记录。  
> **下一步** 先用会话 ID 查 WIN-23 的进程记录，再查域控认证记录核对账号和时间。VPN 日志尚未接入，由值班员查询或标记缺口。

一期可以用模板完成报告。若引入 LLM，只将结构化结果和必要证据交给它解释、整理建议。匹配条件、数据覆盖状态、证据引用和工单状态由程序决定，结案由值班员确认。

## 4. 谁做什么

| 工作 | Wazuh 现成能力 | 自己配置或开发 |
| --- | --- | --- |
| 采集和解析 | Agent、Windows EventChannel、Linux 日志采集、默认解码和规则 | **配置**试点主机组，确认审计策略、采集字段和归档范围 |
| 存储和查询 | Indexer、告警索引、可选原始事件归档、Dashboard | **配置**归档、只读账号和留存。**开发**字段映射、只读查询和证据回链 |
| 告警接入 | Manager、Integrator、自定义脚本入口 | **开发**过滤和转发脚本、接收 API、持久化去重及失败重试 |
| 可疑登录判断 | 登录成功和失败的基础识别及现成规则 | **开发**按主机和账号的「先失败后成功」回查及门槛配置 |
| 下一步推荐 | 提供可查询的数据和告警上下文 | **开发**调查条件表、数据源可用性判断、查询结果与调查卡 |
| 交付给值班员 | Dashboard 可用于查看告警和事件 | **开发**试点页面或工单写入。模型生成解释按需接入 |

## 5. 实施与验收

1. **先验日志。** 在试点环境接入 Windows Agent，收取一条成功和一条失败的已知记录，检查时间、账号、主机字段和归档覆盖。记录未接入的补充数据源。
2. **再验链路。** 为调查服务接入脱敏历史记录或合成样本，逐一验证成功告警进服务、失败记录查得出、报告有原始证据。通过集成和索引日志核对端到端时延。
3. **最后验场景和异常分支。** 回放「5 次失败后成功」「只有一次正常成功」「失败与成功账号或主机不同」「失败事件晚入库」「域控或 VPN 未接」「查询失败」「同一告警重复转发」。逐条核对是否出卡、证据数、推荐顺序和数据状态。重复转发应只产生一张工单。
4. **用甲方样本衡量收益。** 分开报告成功候选告警接收率、已标注目标序列命中率、正常样本误报、首份调查卡 P95、原始证据可核验率，以及有无调查卡时的人工首判耗时。10 分钟、5 次和留存 7 天是试点初值，依据实际样本和存储量调整。

最终交付一套试点采集配置、一个独立调查服务、一类可疑登录调查卡和一份以历史回放为依据的验收记录。

