import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
import runpy
from datetime import datetime, timedelta, timezone
from http.server import ThreadingHTTPServer
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from unittest.mock import patch

from server import Service, handler, normalize
from demo import event


class InvestigationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.service = Service(Path(self.temp.name) / "test.db")
        self.service.retries = []
        self.now = datetime(2026, 12, 12, 2, 14, tzinfo=timezone.utc)

    def tearDown(self):
        self.temp.cleanup()

    def seed(self, host="001", user="alice"):
        for i in range(5):
            self.service.ingest(event(host, user, "failure", self.now-timedelta(minutes=i+1), str(i)))

    def success(self, host="001", user="alice"):
        return event(host, user, "success", self.now, "success")

    def test_matched_with_evidence_and_next_device(self):
        self.seed()
        self.service.ingest(self.success(), True)
        self.service.process_one()
        case = self.service.cases()[0]
        self.assertEqual(case["state"], "review")
        self.assertEqual(case["report"]["failure_count"], 5)
        self.assertEqual(len(case["report"]["evidence"]), 6)
        self.assertEqual(case["report"]["recommendations"][0]["device"], "linux-app-01")
        self.assertIn("192.0.2.30", case["report"]["recommendations"][2]["device"])

    def test_host_user_time_isolation_and_repeated_alert(self):
        self.seed("002")
        self.seed(user="bob")
        self.service.ingest(event("001", "alice", "failure", self.now-timedelta(minutes=11), "old"))
        self.service.ingest(self.success(), True)
        self.service.ingest(self.success(), True)
        self.service.process_one()
        self.assertEqual(len(self.service.cases()), 1)
        self.assertEqual(self.service.cases()[0]["report"]["failure_count"], 0)
        self.assertEqual(self.service.cases()[0]["report"]["query_status"], "coverage_unknown")

    def test_delayed_records_retry_and_restart(self):
        self.service.retries = [0]
        self.service.ingest(self.success(), True)
        self.service.process_one()
        self.assertEqual(self.service.cases()[0]["state"], "queued")
        self.seed()
        replacement = Service(self.service.database)
        replacement.process_one()
        self.assertTrue(replacement.cases()[0]["report"]["matched"])

    def test_same_failure_cannot_count_twice(self):
        failure = event("001", "alice", "failure", self.now-timedelta(minutes=1), "one")
        for _ in range(5):
            self.service.ingest(failure)
        report = self.service.report(normalize(self.success()))
        self.assertEqual(report["failure_count"], 1)

    def test_archive_offset_id_can_repeat_for_distinct_logs(self):
        first = event("001", "alice", "failure", self.now-timedelta(minutes=1), "reused-offset")
        second = event("001", "alice", "failure", self.now-timedelta(seconds=20), "reused-offset")
        self.service.ingest(first)
        self.service.ingest(second)
        self.assertEqual(self.service.report(normalize(self.success()))["failure_count"], 2)

    def test_correlated_copy_keeps_original_syslog_identity(self):
        first = event("001", "alice", "failure", self.now-timedelta(minutes=1), "first")
        first["predecoder"] = {"timestamp":first["timestamp"]}
        correlated = dict(first, id="correlated", timestamp=(self.now-timedelta(seconds=59)).isoformat())
        self.service.ingest(first)
        self.service.ingest(correlated)
        self.assertEqual(self.service.report(normalize(self.success()))["failure_count"], 1)
        alert_copy = dict(first, id="another-alert-offset")
        self.service.ingest(alert_copy)
        self.assertEqual(self.service.report(normalize(self.success()))["failure_count"], 1)

    def test_query_failure_remains_inconclusive(self):
        self.service.ingest(self.success(), True)
        with patch.object(self.service, "search", side_effect=OSError("unavailable")):
            self.service.process_one()
        case = self.service.cases()[0]
        self.assertEqual(case["state"], "inconclusive")
        self.assertEqual(case["report"]["query_status"], "query_failed")

    def test_wazuh_writeback_is_durable_and_contains_next_device(self):
        self.service.writeback = True
        self.seed()
        self.service.ingest(self.success(), True)
        self.service.process_one()
        with patch('server.publish', side_effect=OSError('Indexer temporarily offline')):
            self.service.publish_one()
        with self.service.connect() as db:
            self.assertEqual(db.execute('SELECT count(*) FROM outbox').fetchone()[0],1)
            db.execute('UPDATE outbox SET next_run=0')
        with patch('server.publish') as send:
            self.service.publish_one()
        payload = send.call_args.args[0]
        self.assertEqual(payload['host'],'linux-app-01')
        self.assertEqual(payload['failure_count'],5)
        self.assertIn('sshd',payload['next_steps'])
        self.assertEqual(len(payload['evidence']),6)
        with self.service.connect() as db:
            self.assertEqual(db.execute('SELECT count(*) FROM outbox').fetchone()[0],0)

    def test_indexer_fixed_query_and_evidence_reference(self):
        self.service.backend = "indexer"
        raw = event("001", "alice", "failure", self.now-timedelta(minutes=1), "archive")
        result = {"hits": {"total": {"value": 1, "relation": "eq"}, "hits": [{"_source": raw, "_index": "wazuh-archives-test", "_id": "original"}]}}
        class Response:
            def __enter__(self):
                import io
                return io.StringIO(json.dumps(result))
            def __exit__(self, *args):
                pass
        with patch.dict(os.environ, {"INDEXER_URL": "https://indexer:9200"}), patch("server.urlopen", return_value=Response()) as call:
            report = self.service.report(normalize(self.success()))
        request = call.call_args.args[0]
        query = json.loads(request.data)
        self.assertEqual(query["query"]["bool"]["filter"][0], {"term": {"agent.id": "001"}})
        self.assertEqual(report["evidence"][0]["index_ref"]["id"], "original")

    def test_http_auth_input_and_case_flow(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler(self.service, "test-token"))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        url = f"http://127.0.0.1:{server.server_port}"
        try:
            with self.assertRaises(HTTPError) as ctx:
                urlopen(url+"/api/cases")
            self.assertEqual(ctx.exception.code, 401)
            ctx.exception.close()
            request = Request(url+"/api/wazuh/alerts", data=json.dumps(self.success()).encode(), headers={"Authorization": "Bearer test-token"})
            with urlopen(request) as response:
                self.assertEqual(response.status, 202)
            bad = Request(url+"/api/wazuh/alerts", data=b'{"timestamp":"bad"}', headers={"Authorization": "Bearer test-token"})
            with self.assertRaises(HTTPError) as ctx:
                urlopen(bad)
            self.assertEqual(ctx.exception.code, 400)
            ctx.exception.close()
            self.assertEqual(len(self.service.cases()), 1)
        finally:
            server.shutdown()
            server.server_close()
            thread.join()

    def test_truncated_results_require_attention(self):
        self.seed()
        original = self.service.search
        def truncated(event):
            records, _, start = original(event)
            return records, True, start
        with patch.object(self.service, "search", side_effect=truncated):
            report = self.service.report(normalize(self.success()))
        self.assertTrue(report["matched"])
        self.assertEqual(report["query_status"], "truncated")

    def test_concurrent_duplicate_delivery(self):
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(lambda _: self.service.ingest(self.success(), True), range(12)))
        self.assertEqual(len(self.service.cases()), 1)

    def test_integration_failure_is_spooled_and_replayed(self):
        script = Path(__file__).resolve().parents[1] / "integrations/custom-login-triage"
        integration = runpy.run_path(str(script))
        config = Path(self.temp.name) / "config.json"
        spool = Path(self.temp.name) / "spool"
        config.write_text(json.dumps({"url": "https://triage.invalid/api/wazuh/alerts", "token": "testing", "agents": ["001"], "spool": str(spool)}))
        alert = Path(self.temp.name) / "alert.json"
        alert.write_text(json.dumps(self.success()))
        main = integration["main"]
        main.__globals__["CONFIG"] = config
        with patch("sys.argv", [str(script), str(alert)]), patch.dict(main.__globals__, {"deliver": lambda *_: (_ for _ in ()).throw(OSError())}):
            self.assertEqual(main(), 1)
        self.assertEqual(len(list(spool.glob("*.json"))), 1)
        with patch("sys.argv", [str(script), "--replay"]), patch.dict(main.__globals__, {"deliver": lambda *_: None}):
            self.assertEqual(main(), 0)
        self.assertEqual(len(list(spool.glob("*.json"))), 0)


if __name__ == "__main__":
    unittest.main()
