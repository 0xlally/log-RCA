"""Wazuh Linux investigation service, Python standard library only."""
import base64
import hashlib
import hmac
import ipaddress
import json
import logging
import os
from pathlib import Path
import re
import secrets
import signal
import sqlite3
import ssl
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen
from wazuh_output import document, publish
from investigation_agent import Agent, system_record, TRIGGERS

ROOT = Path(__file__).resolve().parent
SSH = re.compile(r"\b(Accepted|Failed) (?:password|publickey|keyboard-interactive(?:/pam)?) for (?:invalid user )?(\S+) from (\S+)")


def utc(value):
    if not isinstance(value, str):
        raise ValueError("事件需要带时区的 timestamp")
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("timestamp 必须包含时区")
    return parsed.astimezone(timezone.utc)


def stamp(value):
    return value.isoformat(timespec="microseconds").replace("+00:00", "Z")


def normalize(raw):
    if not isinstance(raw, dict):
        raise ValueError("事件必须是 JSON 对象")
    agent = raw.get("agent") or {}
    data = raw.get("data") or {}
    decoder = raw.get("decoder") or {}
    rule = raw.get("rule") or {}
    if not all(isinstance(x, dict) for x in (agent, data, decoder, rule)):
        raise ValueError("agent/data/decoder/rule 必须是对象")
    host = str(agent.get("id") or "")
    if not host:
        raise ValueError("缺少 agent.id，无法确定目标主机")
    match = SSH.search(str(raw.get("full_log", "")))
    groups = rule.get("groups") or []
    system = system_record(decoder.get("name"), data, rule, raw.get("full_log", ""), raw.get("syscheck"))
    if system:
        outcome, user, source = system["outcome"], system["user"], ""
    elif match and decoder.get("name", "").startswith("sshd"):
        outcome = "success" if match[1] == "Accepted" else "failure"
        user, source = match[2], match[3]
    elif decoder.get("name", "").startswith("sshd"):
        outcome = "success" if "authentication_success" in groups else "failure" if "authentication_failed" in groups else None
        user, source = data.get("dstuser"), data.get("srcip")
    else:
        return None
    if not outcome or not user:
        return None
    event_time = stamp(utc(raw.get("timestamp")))
    source = str(source or "")
    if source:
        try:
            source = str(ipaddress.ip_address(source))
        except ValueError:
            raise ValueError("srcip 需要有效 IP 地址")
    manager = raw.get("manager") or {}
    if not isinstance(manager, dict):
        raise ValueError("manager 必须是对象")
    # Archives can reuse Wazuh's alert-offset id for several distinct records.
    # Use the original log and envelope time to distinguish those records and
    # identify the same record across the alert and archive streams.
    source_time = event_time
    predecoder = raw.get("predecoder") or {}
    if isinstance(predecoder, dict) and predecoder.get("timestamp"):
        try:
            source_time = stamp(utc(predecoder["timestamp"]))
        except ValueError:
            pass
    record = [source_time, raw.get("location"), raw["full_log"]] if raw.get("full_log") else [raw.get("id"), event_time, data]
    identity = [manager.get("name", "default"), host, record]
    key = hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()
    return {**(system or {}), "id": key, "host": host, "host_name": str(agent.get("name") or host),
            "user": str(user), "source": source, "outcome": outcome,
            "time": event_time, "observed": source_time, "raw": raw}


class Service:
    def __init__(self, database, backend="local"):
        self.database = str(database)
        self.backend = backend
        self.agent = Agent(self.history, self.archive)
        self.writeback = os.getenv('WAZUH_WRITEBACK', '0') == '1'
        if backend not in ("local", "indexer"):
            raise ValueError("BACKEND 应为 local 或 indexer")
        self.threshold = int(os.getenv("FAILURE_THRESHOLD", "5"))
        self.window = int(os.getenv("WINDOW_SECONDS", "600"))
        self.retries = [int(x) for x in os.getenv("RETRY_DELAYS", "5,15,30").split(",") if x]
        if self.threshold < 1 or self.window < 1 or any(x < 0 for x in self.retries):
            raise ValueError("门槛和时间窗必须为正，重试延迟必须非负")
        self.stop = threading.Event()
        Path(self.database).parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as db:
            db.executescript("""
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS events(id TEXT PRIMARY KEY, host TEXT, user TEXT, time TEXT, payload TEXT);
                CREATE INDEX IF NOT EXISTS event_lookup ON events(host,user,time);
                CREATE TABLE IF NOT EXISTS cases(id TEXT PRIMARY KEY, event TEXT, report TEXT, state TEXT,
                    attempts INTEGER DEFAULT 0, next_run REAL DEFAULT 0, updated TEXT);
                CREATE TABLE IF NOT EXISTS outbox(id TEXT PRIMARY KEY, payload TEXT, next_run REAL DEFAULT 0);
            """)
            db.execute("UPDATE cases SET state='queued' WHERE state='processing'")
            if self.writeback:
                for row in db.execute("SELECT * FROM cases WHERE state IN ('review','inconclusive')").fetchall():
                    self.enqueue_output(db, row['id'], json.loads(row['event']), json.loads(row['report']), row['state'], row['updated'])

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.database, timeout=15)
        db.row_factory = sqlite3.Row
        try:
            with db:
                yield db
        finally:
            db.close()

    def ingest(self, raw, investigate=False):
        event = normalize(raw)
        if not event:
            return {"status": "ignored", "reason": "未识别的 Linux 认证或权限事件"}
        now = stamp(datetime.now(timezone.utc))
        with self.connect() as db:
            db.execute("INSERT OR IGNORE INTO events VALUES(?,?,?,?,?)", (event["id"], event["host"], event["user"], event["time"], json.dumps(event)))
            if investigate and event["outcome"] in TRIGGERS:
                db.execute("INSERT OR IGNORE INTO cases(id,event,report,state,updated) VALUES(?,?,?,'queued',?)",
                           (event["id"], json.dumps(event), "{}", now))
                return {"status": "accepted", "case_id": event["id"]}
        return {"status": "stored", "event_id": event["id"]}

    def search(self, event):
        start = stamp(utc(event["time"]) - timedelta(seconds=self.window))
        return self.history(event, start, "login")

    def history(self, event, start, purpose):
        end = event["time"]
        if purpose == "followup":
            end = stamp(min(datetime.now(timezone.utc),utc(end)+timedelta(hours=24)))
        else:
            # Several records can arrive in the same Filebeat batch.
            end = stamp(utc(end) + timedelta(milliseconds=1))
        if purpose == "creation":
            kinds = {"created"}
        elif purpose in ("activity", "followup"):
            kinds = {"success", "failure", "group_grant", "sudo_root"}
        else:
            kinds = {"success", "failure"}
        if self.backend == "local":
            with self.connect() as db:
                rows = db.execute("""SELECT payload FROM events WHERE host=? AND user=? AND time>=? AND time<?
                    AND json_extract(payload,'$.outcome') IN (SELECT value FROM json_each(?))
                    AND id!=? ORDER BY time DESC LIMIT 1001""",
                    (event["host"], event["user"], start, end, json.dumps(list(kinds)), event["id"])).fetchall()
            return [json.loads(x[0]) for x in rows[:1000]], len(rows) > 1000, start
        filters = [{"term": {"agent.id": event["host"]}}]
        if purpose == "creation":
            filters += [{"term": {"decoder.name": "useradd"}}, {"term": {"data.dstuser": event["user"]}}]
        elif purpose in ("activity", "followup"):
            filters += [{"bool": {"minimum_should_match": 1, "should": [
                {"term": {key: event["user"]}} for key in ("data.dstuser", "data.srcuser")]}}]
        hits, truncated = self.archive(filters, start, end)
        events = []
        for hit in hits:
            item = normalize(hit["_source"])
            if (item and item["host"] == event["host"] and item["user"] == event["user"]
                    and item["id"] != event["id"] and item["outcome"] in kinds
                    and start <= item["time"] < end):
                item["index_ref"] = {"index": hit["_index"], "id": hit["_id"]}
                events.append(item)
        return events, truncated, start

    def archive(self, filters, start, end, limit=1000):
        base = os.environ.get("INDEXER_URL", "")
        if urlparse(base).scheme != "https":
            raise ValueError("INDEXER_URL 需要 HTTPS")
        index = os.getenv("INDEXER_INDEX", "wazuh-archives-*")
        if not re.fullmatch(r"[a-zA-Z0-9_*.,-]+", index):
            raise ValueError("INDEXER_INDEX 格式错误")
        query = {"size": limit, "track_total_hits": True, "sort": [{"timestamp": "desc"}],
                 "query": {"bool": {"filter": filters + [{"range": {"timestamp": {"gte": start, "lt": end}}}]}}}
        credentials = os.environ.get("INDEXER_USER", "") + ":" + os.environ.get("INDEXER_PASSWORD", "")
        request = Request(base.rstrip("/") + "/" + index + "/_search", data=json.dumps(query).encode(),
                          headers={"Authorization": "Basic " + base64.b64encode(credentials.encode()).decode(), "Content-Type": "application/json"})
        context = ssl.create_default_context(cafile=os.environ.get("INDEXER_CA") or None)
        with urlopen(request, timeout=10, context=context) as response:
            result = json.load(response)
        if result.get("timed_out") or result.get("_shards", {}).get("failed", 0) or result.get("_shards", {}).get("total") == 0:
            raise ValueError("索引查询超时或分片失败")
        hits = result["hits"]["hits"]
        total = result["hits"]["total"]
        total_count = total["value"] if isinstance(total, dict) else total
        truncated = total_count > len(hits) or (isinstance(total, dict) and total.get("relation") != "eq")
        return hits, truncated

    def report(self, event):
        if event["outcome"] != "success":
            return self.agent.investigate(event, self.backend, self.threshold)
        records, truncated, start = self.search(event)
        # Multiple auth events can have the same manager timestamp after an agent reconnects.
        # Only count failures strictly preceding success on the source clock.
        success_at = event.get("observed",event["time"])
        since = stamp(utc(success_at) - timedelta(seconds=self.window))
        records = [x for x in records if since <= x.get("observed",x["time"]) < success_at]
        failures = {x["id"]: x for x in records if x["outcome"] == "failure"}
        matched = len(failures) >= self.threshold
        end = stamp(utc(event["time"]) + timedelta(minutes=10))
        host, user = event["host_name"], event["user"]
        common = {"start": start, "end": event["time"], "keys": {"agent_id": event["host"], "user": user}}
        recommendations = [
            {"priority": 1, "device": host, "source": "sshd 认证日志", "availability": "已配置查询后端",
             "question": "核对失败原因、成功认证方式和来源是否一致，联系账号本人或维护工单确认操作。", **common},
            {"priority": 2, "device": host, "source": "sudo / auditd / EDR 进程审计", "availability": "待确认采集覆盖",
             "question": "检查成功登录后的提权和程序活动。若有会话或进程标识，结合账号、主机和会话关联。", "start": event["time"], "end": end, "keys": common["keys"]}
        ]
        if event["source"]:
            recommendations.append({"priority": 3, "device": "来源地址 " + event["source"] + " 对应设备或 VPN / 跳板机",
                                    "source": "资产映射与网关会话日志", "availability": "待接入资产或网关数据",
                                    "question": "先核对事件时刻的地址归属，再决定补查哪台来源设备的终端日志。共享出口需要网关会话映射。", **common})
        report = {"matched": matched, "failure_count": len(failures), "threshold": self.threshold,
                "query_status": "truncated" if truncated else "records_found" if records else "coverage_unknown",
                "coverage": "覆盖待核验，零匹配需核对日志接入和保留范围", "backend": self.backend,
                "summary": f"{host} 上 {user} 成功登录前 {self.window // 60} 分钟发现 {len(failures)} 条失败记录，" + ("达到调查门槛，待人工核验。" if matched else "等待补证或人工核对采集覆盖。"),
                "evidence": sorted(failures.values(), key=lambda x: x.get("observed",x["time"])) + [event],
                "recommendations": recommendations, "window": common,
                "source_relation": "同一来源" if failures and event["source"] and all(x["source"] == event["source"] for x in failures.values()) else "来源不同或缺失，需核查" if failures else "当前没有失败记录可供比较来源"}
        return self.agent.enrich_login(event, report)

    def process_one(self):
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM cases WHERE state='queued' AND next_run<=? ORDER BY next_run LIMIT 1", (time.time(),)).fetchone()
            if row is None:
                return False
            db.execute("UPDATE cases SET state='processing' WHERE id=?", (row["id"],))
        event = json.loads(row["event"])
        try:
            report = self.report(event)
        except (ValueError, KeyError, TypeError, OSError, URLError, HTTPError) as error:
            logging.warning("Investigation query failed (%s)", type(error).__name__)
            report = {"matched": False, "query_status": "query_failed", "summary": "日志查询失败，请检查查询后端、证书和索引权限。", "evidence": [event], "recommendations": []}
        attempts = row["attempts"] + 1
        needs_retry = not report["matched"] or report["query_status"] in ("truncated", "query_failed") or report.get("retry_missing")
        # Recheck even an initial match once so Filebeat can finish its batch.
        retry = attempts <= len(self.retries) and (needs_retry or attempts == 1)
        state = "queued" if retry else "review" if report["matched"] else "inconclusive"
        if not retry and report.get("graph") and report["matched"]:
            self.agent.assess(event, report)
        updated = stamp(datetime.now(timezone.utc))
        with self.connect() as db:
            db.execute("UPDATE cases SET report=?,state=?,attempts=?,next_run=?,updated=? WHERE id=?",
                       (json.dumps(report), state, attempts, time.time() + (self.retries[attempts-1] if retry else 0), updated, row["id"]))
            if self.writeback and (not retry or event["outcome"] != "success"):
                self.enqueue_output(db, row['id'], event, report, state, updated)
        return True

    def enqueue_output(self, db, case_id, event, report, state, updated):
        payload = document({'id':case_id, 'event':event, 'report':report, 'state':state, 'updated':updated})
        db.execute('INSERT OR REPLACE INTO outbox(id,payload,next_run) VALUES(?,?,0)', (case_id, json.dumps(payload)))

    def publish_one(self):
        if not self.writeback:
            return
        with self.connect() as db:
            row = db.execute('SELECT * FROM outbox WHERE next_run<=? LIMIT 1', (time.time(),)).fetchone()
        if row is None:
            return
        try:
            publish(json.loads(row['payload']))
        except (ValueError, KeyError, TypeError, OSError, URLError):
            logging.warning('Wazuh writeback failed; retained for retry')
            with self.connect() as db:
                db.execute('UPDATE outbox SET next_run=? WHERE id=? AND payload=?', (time.time()+5,row['id'],row['payload']))
            return
        with self.connect() as db:
            db.execute('DELETE FROM outbox WHERE id=? AND payload=?', (row['id'],row['payload']))

    def worker(self):
        while not self.stop.is_set():
            try:
                self.publish_one()
                if not self.process_one():
                    self.stop.wait(0.5)
            except Exception:
                logging.exception("Worker interrupted, will recover queued tasks on restart")
                self.stop.wait(1)

    def cases(self):
        with self.connect() as db:
            rows = db.execute("SELECT * FROM cases ORDER BY updated DESC LIMIT 100").fetchall()
        return [{"id": x["id"], "state": x["state"], "attempts": x["attempts"], "updated": x["updated"], "event": json.loads(x["event"]), "report": json.loads(x["report"])} for x in rows]


def handler(service, token):
    class Handler(BaseHTTPRequestHandler):
        timeout = 10

        def log_message(self, fmt, *args):
            logging.info("HTTP %s %s", self.command, self.path.split("?")[0])

        def send(self, status, body, content_type="application/json; charset=utf-8"):
            payload = json.dumps(body, ensure_ascii=False).encode() if isinstance(body, (dict, list)) else body
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; frame-ancestors 'none'")
            self.end_headers()
            self.wfile.write(payload)

        def authorized(self):
            return hmac.compare_digest(self.headers.get("Authorization", ""), "Bearer " + token)

        def do_GET(self):
            route = urlparse(self.path).path
            if route == "/health":
                return self.send(200, {"status": "ok"})
            if route == '/':
                return self.send(200, {'service':'Linux investigation agent', 'interface':'Wazuh Dashboard',
                                       'url':os.getenv('WAZUH_DASHBOARD_URL','https://localhost:8443/app/dashboards#/view/login-triage')})
            if not self.authorized():
                return self.send(401, {"error": "需要 Bearer Token"})
            if route == "/api/cases":
                return self.send(200, {"backend": service.backend, "cases": service.cases()})
            return self.send(404, {"error": "未找到接口"})

        def do_POST(self):
            if not self.authorized():
                return self.send(401, {"error": "需要 Bearer Token"})
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0 or length > 1024 * 1024:
                    return self.send(413, {"error": "请求体限制 1MB"})
                raw = json.loads(self.rfile.read(length))
                route = urlparse(self.path).path
                if route in ("/api/wazuh/alerts", "/api/events"):
                    result = service.ingest(raw, investigate=route.endswith("alerts"))
                    return self.send(202, result)
                if route.startswith("/api/cases/") and route.endswith("/retry"):
                    key = route.split("/")[3]
                    with service.connect() as db:
                        changed = db.execute("""UPDATE cases SET state='queued', attempts=0,next_run=0
                            WHERE id=? AND state!='processing' AND json_extract(event,'$.origin') IS NULL""", (key,)).rowcount
                    return self.send(202 if changed else 409, {"status": "queued" if changed else "历史只读、未找到或正在调查"})
                return self.send(404, {"error": "未找到接口"})
            except (ValueError, TypeError, KeyError, AttributeError) as error:
                return self.send(400, {"error": str(error)})

    return Handler


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    data = Path(os.getenv("DATA_DIR", str(ROOT / "data")))
    data.mkdir(parents=True, exist_ok=True)
    token_path = data / "access-token"
    token = os.getenv("API_TOKEN", "")
    if not token:
        if not token_path.exists():
            token_path.write_text(secrets.token_urlsafe(32), encoding="utf-8")
            token_path.chmod(0o600)
        token = token_path.read_text(encoding="utf-8").strip()
    if len(token) < 24:
        raise ValueError("API_TOKEN 至少 24 字符")
    service = Service(data / "investigation.db", os.getenv("BACKEND", "local"))
    server = ThreadingHTTPServer((os.getenv("BIND", "127.0.0.1"), int(os.getenv("PORT", "8080"))), handler(service, token))
    server.daemon_threads = True
    threading.Thread(target=service.worker, daemon=True).start()
    logging.info("Listening on http://%s:%s; backend=%s; token file=%s", *server.server_address, service.backend, token_path)
    signal.signal(signal.SIGTERM, lambda *_: threading.Thread(target=server.shutdown, daemon=True).start())
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        service.stop.set()
        server.server_close()


if __name__ == "__main__":
    main()
