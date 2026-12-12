"""Bounded review of an allowlisted, de-identified event summary."""
import json
import logging
import os
from datetime import datetime
from http.client import HTTPSConnection
from pathlib import Path


PROMPT = """你是防御性日志调查员。只能输出 JSON 对象。events 每项为证据编号、事件类型、相对触发时间（秒）。
首轮有工具时必须挑一个最能消除歧义的工具，返回 {"action":"工具名"}。根据结果选择另一工具或结束。
无工具或证据足够时返回 {"action":"finish","risk":"待核实","check":1,"hypothesis":1,"evidence":[1]}。
check 是 checks 补查项编号。hypothesis 是 hypotheses 中最值得核实的假设编号。evidence 为所依据的事件编号整数列表。
risk 只能选 优先核查、待核实、证据不足。未接入、截断、零命中不能证明安全。同账号或 IP 不代表同一人。
工具只返回候选记录数，不据此推断采集正常或异常。不得认定攻击或结案。"""
HYPOTHESES = {
    "created": "新建账号可能未经审批",
    "group_grant": "管理组授权可能超出工单范围",
    "sudo_root": "高权限操作可能超出授权范围",
    "success": "登录操作可能未经账号本人授权",
    "config_change": "配置变更可能不在维护计划内",
    "agent_offline": "采集异常可能造成日志缺口",
}
ROUNDS = 3
MAX_OUTPUT = 320
TOKEN_BUDGET = 8192


def complete(key, model, facts, remaining):
    messages = [{"role": "system", "content": PROMPT},
                {"role": "user", "content": json.dumps(facts, ensure_ascii=False, separators=(",", ":"))}]
    # Reserve a conservative UTF-8 byte bound plus chat framing before billing another round.
    if sum(len(m["content"].encode()) for m in messages) + 128 + MAX_OUTPUT > remaining:
        raise ValueError("budget")
    body = {"model": model, "messages": messages, "max_tokens": MAX_OUTPUT, "temperature": 0,
            "thinking": {"type": "disabled"}, "response_format": {"type": "json_object"}}
    conn = HTTPSConnection("api.deepseek.com", timeout=25)
    try:
        conn.request("POST", "/chat/completions", json.dumps(body).encode(),
                     {"Authorization": "Bearer " + key, "Content-Type": "application/json"})
        response = conn.getresponse()
        if response.status != 200:
            logging.warning("DeepSeek HTTP %d", response.status)
            raise ValueError("upstream")
        result = json.loads(response.read(65536))
    finally:
        conn.close()
    choice = result["choices"][0]
    if choice["finish_reason"] != "stop":
        raise ValueError("unfinished")
    return json.loads(choice["message"]["content"]), int(result["usage"]["total_tokens"])


def review(report, tools):
    trace = report["agent_steps"] = []
    report["tokens"] = 0
    try:
        path = os.getenv("DEEPSEEK_KEY_FILE")
        key = Path(path).read_text().strip() if path else os.getenv("DEEPSEEK_API_KEY", "").strip()
        if not key:
            return
        model = os.getenv("DEEPSEEK_MODEL", "deepseek-flash")
        nodes = report["graph"]["nodes"]
        anchor = datetime.fromisoformat(report["trigger_time"])
        # Labels, device roles and status values are server constants, never raw log fields.
        selected = sorted({0, report["trigger_index"], *range(max(0,len(nodes)-14),len(nodes))})
        hypotheses = [HYPOTHESES[nodes[report["trigger_index"]]["type"]], "可能是正常的授权操作或计划维护",
                      "目前证据不足以区分异常和正常操作"]
        facts = {"events": [[i+1, nodes[i]["label"], round((datetime.fromisoformat(nodes[i]["time"])-anchor).total_seconds(),3)]
                            for i in selected], "hypotheses":list(enumerate(hypotheses,1)),
                 "trigger": report["trigger_kind"], "query": report["query_status"],
                 "failed": report["failure_count"], "event_count": len(nodes),
                 "checks": [[s["priority"], s["source"], s["availability"]] for s in report["recommendations"]],
                 "results": trace}
        for i in range(ROUNDS):
            facts["tools"] = list(tools) if i < ROUNDS-1 else []
            answer, used = complete(key, model, facts, TOKEN_BUDGET-report["tokens"])
            report["tokens"] += used
            action = answer["action"]
            if action in facts["tools"]:
                observation = tools.pop(action)()
                trace.append({"tool": action, "result": observation})
                continue
            if action != "finish" or (i == 0 and tools):
                raise ValueError("invalid plan")
            check, risk = answer["check"], answer["risk"]
            if type(check) is not int or not 1 <= check <= len(report["recommendations"]):
                raise ValueError("check")
            if risk not in ("优先核查", "待核实", "证据不足"):
                raise ValueError("risk")
            hypothesis, refs = answer["hypothesis"], answer["evidence"]
            if type(hypothesis) is not int or not 1 <= hypothesis <= len(hypotheses):
                raise ValueError("hypothesis")
            if not isinstance(refs,list) or not 1 <= len(refs) <= len(selected) or any(
                    type(r) is not int or r-1 not in selected for r in refs):
                raise ValueError("evidence")
            cited = [nodes[j-1] for j in sorted(set(refs))]
            labels = "、".join(dict.fromkeys(n["label"] for n in cited))
            step = report["recommendations"][check-1]
            report.update(analysis_mode=model, ai_risk=risk, ai_check=check,
                          ai_evidence=[n["id"] for n in cited],
                          ai_review=f"待证假设：{hypotheses[hypothesis-1]}。依据：{labels}。建议第 {check} 项，{step['question']}")
            return
    except Exception as exc:
        # An optional model must never strand the worker, even on a malformed provider response.
        logging.warning("DeepSeek review unavailable (%s)", type(exc).__name__)
        report["analysis_mode"] = "rules_fallback"
