"""Read-only investigation plans for Wazuh Linux evidence."""
from datetime import datetime, timedelta
import json
import os
from pathlib import Path
from deepseek import review


HOST_EVENTS = {"config_change", "agent_offline"}
TRIGGERS = HOST_EVENTS | {"success", "sudo_root", "group_grant", "created"}
LABELS = {"created": "创建账号", "group_grant": "加入管理组", "sudo_root": "使用 sudo 切换到 root",
          "config_change": "配置文件变更", "agent_offline": "采集端断连或停止",
          "failure": "SSH 登录失败", "success": "SSH 登录成功"}


def system_record(decoder, data, rule, line, syscheck=None):
    rid = str(rule.get("id", ""))
    if rid in ("504","506"):
        return {"outcome": "agent_offline", "user": "未知", "agent_state": "断连" if rid == "504" else "停止"}
    if rid in ("550","553","554") and isinstance(syscheck, dict):
        path = str(syscheck.get("path", ""))
        if path.startswith(("/etc/ssh/", "/etc/sudoers.d/", "/opt/rca-fixture/")) or path in (
                "/etc/sudoers", "/etc/passwd", "/etc/shadow", "/etc/group"):
            return {"outcome": "config_change", "user": "未知", "path": path,
                    "change": {"550":"修改","553":"删除","554":"新增"}[rid]}
    user, actor = data.get("dstuser"), data.get("srcuser")
    if decoder == "useradd" and user and (rid == "5902" or "new user: name=" in line):
        return {"outcome": "created", "user": user, "uid": data.get("uid")}
    if decoder in ("gpasswd", "rca-usermod") and user and data.get("group") in ("sudo", "wheel"):
        if rid in ("2961", "100210", "100211") or (not rid and "added by" in line):
            return {"outcome": "group_grant", "user": user, "actor": actor, "group": data["group"]}
    if (decoder == "sudo" and user == "root" and actor and actor != "root"
            and data.get("command") and rid in ("5402", "5403", "5407")
            and " ; USER=root ; " in line and "COMMAND=" in line
            and not any(word in line for word in ("NOT in sudoers", "NOT allowed", "incorrect password"))):
        return {"outcome": "sudo_root", "user": actor, "actor": actor}


def shift(value, **offset):
    dt = datetime.fromisoformat(value) + timedelta(**offset)
    return dt.isoformat(timespec="microseconds").replace("+00:00", "Z")


def observed(event):
    return event.get("observed", event["time"])


def graph(report, trigger):
    nodes = [{"id": e["id"], "type": e["outcome"], "time": observed(e),
              "label": LABELS[e["outcome"]]} for e in report["evidence"]]
    edges = [{"from": a["id"], "to": b["id"], "relation": "同机同名账号，按时间排列"}
             for a, b in zip(nodes, nodes[1:])]
    report["graph"] = {"nodes": nodes, "edges": edges}
    report["trigger_index"] = next(i for i,n in enumerate(nodes) if n["id"]==trigger["id"])
    report["trigger_time"] = observed(trigger)
    report["trigger_kind"] = LABELS[trigger["outcome"]]
    report["timeline"] = " → ".join(n["time"][11:19]+" "+n["label"] for n in nodes[-12:]) + " (UTC)"
    report["analysis_mode"] = "rules"
    return report


class Agent:
    def __init__(self, history, archive):
        self.history = history
        self.archive = archive
        path = os.getenv("DEVICE_CONFIG")
        self.devices = json.loads(Path(path).read_text(encoding="utf-8")) if path else {}
        for cfg in self.devices.values():
            if not isinstance(cfg,dict) or not isinstance(cfg.get("agent_id"),str) or not cfg["agent_id"]:
                raise ValueError("Each configured device requires agent_id")

    def network(self, event, report, sessions):
        sources = sorted({x["source"] for x in sessions if x["source"]})
        keys = {"agent_id": event["host"], "user": event["user"], "candidate_ips": sources}
        start = shift(min((x["time"] for x in sessions), default=event["time"]), minutes=-5)
        end = shift(event["time"], minutes=5)
        for kind, title, logs, question in (
            ("vpn", "VPN", "VPN 地址分配记录", "核实当时账号与会话、来源设备的对应关系。"),
            ("gateway", "堡垒机", "堡垒机会话记录", "核对目标主机、操作账号与实际登录人。"),
            ("firewall", "防火墙", "连接及 NAT 转换记录", "比对源地址、目的主机、端口与时间。共享 IP 不能证明操作人身份。"),
            ("assets", "资产台账", "资产归属记录", "核对事件发生时的 IP 归属与负责人。"),
            ("windows", "Windows", "Windows 登录记录", "经资产映射确认来源设备后，核对对应登录会话。"),
            ("edr", "EDR", "终端进程审计", "用主机与会话标识核对进程，确认是否属于正常维护。")):
            cfg = self.devices.get(kind, {})
            state = "未接入"
            refs = []
            if cfg and report["backend"] == "indexer":
                if not sources:
                    state = "缺少登录来源地址，待补证"
                else:
                    filters = [{"term": {"agent.id": cfg["agent_id"]}},
                               {"terms": {"data.srcip": sources[:20]}}]
                    try:
                        hits, partial = self.archive(filters, start, end, 20)
                        refs = [{"index": h["_index"], "id": h["_id"]} for h in hits[:20]]
                        state = ("结果截断" if partial or len(hits) > 20 or len(sources) > 20
                                 else "候选记录待核实" if refs else "零匹配，覆盖未知")
                    except (ValueError, OSError, KeyError, TypeError):
                        state = "查询失败"
            steps = report["recommendations"]
            steps.append({"priority": len(steps)+1, "device": cfg.get("name", title), "source": logs,
                          "availability": state, "keys": keys, "start": start, "end": end,
                          "question": question, "index_refs": refs})

    def enrich_login(self, event, report):
        report["risk"] = "优先核查" if report["matched"] else "证据不足"
        self.network(event, report, [event])
        return graph(report, event)

    def host_report(self, event, backend):
        end = event["time"]
        start = shift(end, hours=-24)
        offline = event["outcome"] == "agent_offline"
        refs = []
        state = "coverage_unknown"
        if backend == "indexer":
            filters = [{"term":{"agent.id": event["host"]}}]
            if offline:
                filters.append({"bool":{"must_not":[{"terms":{"rule.id":["504","506"]}}]}})
            else:
                filters.append({"term":{"syscheck.path":event["path"]}})
            hits, partial = self.archive(filters, start, end, 10)
            refs = [{"time":x["_source"]["timestamp"], "index":x["_index"], "id":x["_id"]} for x in hits]
            state = "truncated" if partial else "records_found" if refs else "coverage_unknown"
        host = event["host_name"]
        if offline:
            summary = f"{host} 的 Agent 报告{event['agent_state']}。此前最近一条归档为 " + (refs[0]["time"] if refs else "24 小时内未查到")
            logs, question = "Agent 与 Manager 运行日志", "核对心跳、维护窗口和网络状态，确认是否恢复采集。"
        else:
            summary = f"{host} 上{event['change']}了 {event['path']}，操作人待核实。"
            logs, question = "文件完整性与进程审计", "比对变更单、文件哈希与操作会话，核对维护人。"
        step = {"priority":1, "device":host, "source":logs, "question":question, "availability":"需人工核验",
                "start":start, "end":end, "keys":{"agent_id":event["host"]}, "index_refs":refs}
        return graph({"matched":True, "backend":backend, "query_status":state, "risk":"优先核查",
                      "failure_count":0, "evidence":[event], "summary":summary, "recommendations":[step],
                      "coverage":"历史归档仅代表可见记录，不能据此证明连续采集或确定操作者。"},event)

    def investigate(self, event, backend, threshold):
        if event["outcome"] in HOST_EVENTS:
            return self.host_report(event, backend)
        end = event["time"]
        new = event["outcome"] == "created"
        if new:
            created, p1, start = event, False, end
            activity, p2, recent = self.history(event, end, "followup")
        else:
            creations, p1, start = self.history(event, shift(end, days=-30), "creation")
            activity, p2, recent = self.history(event, shift(end, hours=-24), "activity")
            created = max((x for x in creations if observed(x) <= observed(event)), key=observed, default=None)
        since = observed(created) if created else ""
        records = {x["id"]: x for x in activity if since <= observed(x) and (new or observed(x) <= observed(event))}
        items = sorted(records.values(), key=observed)
        sessions = [x for x in items if x["outcome"] == "success"]
        failed = sum(x["outcome"] == "failure" for x in items)
        priority = (not new and bool(since and since >= shift(observed(event), hours=-24))) or failed >= threshold
        if new:
            priority |= any(x["outcome"] in ("group_grant","sudo_root") for x in items)
            end = shift(end, hours=24)
        host, user = event["host_name"], event["user"]
        action = LABELS[event["outcome"]] + (" " + event["group"] if event.get("group") else "")
        age = "最近的创建记录为 " + since if created else "近 30 天未找到创建记录，账号年龄未知"
        status = "truncated" if p1 or p2 else "records_found" if created or items else "coverage_unknown"
        keys = {"agent_id": event["host"], "user": user}
        steps = [{"priority": 1, "device": host, "source": "auth.log / auditd 与变更单",
                  "availability": "需人工核验", "keys": keys, "start": recent, "end": end,
                  "question": "核对授权人、账号 UID、会话和工单。入组不代表已使用权限。"}]
        evidence = [event] + items if new else ([created] if created else []) + items + [event]
        if new:
            age = "创建时间为 " + since
        report = {"backend": backend, "matched": True, "query_status": status,
                  "retry_missing": not created, "created_at": since or None,
                  "risk": "优先核查" if priority else "待核实", "failure_count": failed,
                  "summary": f"{host} 上 {user} {action}。{age}。{'创建后已入库的' if new else '此前 24 小时的'}成功登录记录共 {len(sessions)} 条，需核对授权。",
                  "window": {"start": start, "end": end, "keys": keys},
                  "coverage": "创建记录回看 30 天，活动回看 24 小时。时间相近不能证明同一会话，未接入数据不能排除风险。",
                  "evidence": evidence, "recommendations": steps}
        self.network(event, report, sessions)
        return graph(report,event)

    def assess(self, event, report):
        def read_context(name, hours, terms):
            start = shift(event["time"], hours=-hours)
            filters = [{"term":{"agent.id":event["host"]}}, {"terms":{"rule.id":terms}}]
            if name == "同账号历史登录":
                filters.append({"term":{"data.dstuser":event["user"]}})
            try:
                hits, partial = self.archive(filters,start,event["time"],50)
                report.setdefault("tool_evidence", {})[name] = {
                    "start":start, "end":event["time"],
                    "refs":[{"id":h["_id"], "index":h["_index"]} for h in hits]}
                return {"hits": len(hits), "status": "截断" if partial else "有记录" if hits else "零匹配，覆盖未知"}
            except (ValueError, KeyError, TypeError, OSError):
                return {"status":"查询失败"}

        tools = {}
        if report["backend"] == "indexer":
            plans = {"主机近一小时权限变更": (1, ["2961","100210","100211","5402","5403","5407"]),
                     "主机近一天采集状态": (24, ["503","504","506"]),
                     "主机近一小时配置变更": (1, ["550","553","554"])}
            if event["outcome"] not in HOST_EVENTS:
                plans["同账号历史登录"] = (168, ["5715","40112"])
            for name, (hours, terms) in plans.items():
                tools[name] = lambda n=name,h=hours,t=terms: read_context(n,h,t)
        review(report, tools)
