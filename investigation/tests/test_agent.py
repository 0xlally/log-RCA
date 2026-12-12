import json
import os
from pathlib import Path
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from demo import event
from server import Service, normalize
from wazuh_output import document


class AgentTests(unittest.TestCase):
    def setUp(self):
        env = patch.dict(os.environ, {"DEEPSEEK_API_KEY":"", "DEEPSEEK_KEY_FILE":"",
                                     "WAZUH_WRITEBACK":"0","DEVICE_CONFIG":""})
        env.start()
        self.addCleanup(env.stop)
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.svc = Service(Path(root.name)/"cases.db")
        self.svc.retries = []
        self.t = datetime.now(timezone.utc)-timedelta(minutes=5)

    def raw(self, sec, rid, decoder, **data):
        return {"timestamp":(self.t+timedelta(seconds=sec)).isoformat(), "id":str(sec),
                "rule":{"id":rid},"agent":{"id":"001","name":"private-host"},
                "decoder":{"name":decoder}, "data":data}

    def grant(self):
        return self.raw(90,"100210","rca-usermod",dstuser="CaseTest",group="sudo")

    def login(self, seconds, result="success"):
        return event("001","CaseTest",result,self.t+timedelta(seconds=seconds),str(seconds))

    def seed(self):
        for e in [self.raw(0,"5902","useradd",dstuser="CaseTest"),self.login(70),self.grant()]:
            self.svc.ingest(e)
        return self.raw(110,"5402","sudo",srcuser="CaseTest",dstuser="root",
                        command="private-command") | {"full_log":"TTY=1 ; USER=root ; COMMAND=private-command"}

    def test_creation_login_grant_sudo(self):
        self.svc.ingest(self.seed(),True)
        self.svc.process_one()
        case = self.svc.cases()[0]
        doc = document(case)
        self.assertEqual(doc["user"],"CaseTest")
        self.assertEqual([n["type"] for n in doc["graph"]["nodes"]],["created","success","group_grant","sudo_root"])
        self.assertEqual(len(doc["graph"]["edges"]),3)
        self.assertIn("防火墙",doc["next_devices"])
        self.assertIn("未接入",doc["next_steps"])
        self.assertEqual(doc["analysis_mode"],"rules")

    def test_wrong_user_and_previous_identity_excluded(self):
        raw = self.seed()
        self.svc.ingest(self.raw(75,"5902","useradd",dstuser="CaseTest"))
        self.svc.ingest(self.login(80)|{"agent":{"id":"009"}})
        report = self.svc.report(normalize(raw))
        self.assertEqual([e["outcome"] for e in report["evidence"]],["created","group_grant","sudo_root"])

    def test_replay_same_millisecond_and_future_failure(self):
        for sec in [1,2,3,4,5,8]:
            original = self.login(sec,"failure")
            self.svc.ingest(original | {"predecoder":{"timestamp":original["timestamp"]},
                                        "timestamp":self.login(6)["timestamp"]})
        result = self.svc.report(normalize(self.login(6)))
        self.assertEqual(result["failure_count"],5)

    def test_no_privilege_inference_from_failed_request(self):
        e = self.seed()
        self.assertIsNone(normalize(e|{"rule":{"id":"5401"}}))
        self.assertIsNone(normalize(e|{"full_log":"user NOT in sudoers ; USER=root ; COMMAND=x"}))
        self.assertIsNone(normalize(self.grant()|{"data":{"dstuser":"test","group":"staff"}}))

    def test_missing_history_not_old_account(self):
        r = self.svc.report(normalize(self.grant()))
        self.assertIsNone(r["created_at"])
        self.assertEqual(r["query_status"],"coverage_unknown")
        self.assertTrue(r["retry_missing"])

    def test_host_events_and_non_sensitive_file(self):
        for rid,kind in [("550","config_change"),("504","agent_offline"),("506","agent_offline")]:
            raw = self.raw(30,rid,"ossec") | {"syscheck":{"path":"/etc/ssh/sshd_config"}}
            self.assertEqual(normalize(raw)["outcome"],kind)
            self.assertEqual(self.svc.report(normalize(raw))["query_status"],"coverage_unknown")
        self.assertIsNone(normalize(self.raw(30,"550","syscheck")|{"syscheck":{"path":"/tmp/test"}}))

    def test_new_account_only_later_activity(self):
        self.svc.ingest(self.login(20))
        self.svc.ingest(self.login(120))
        report = self.svc.report(normalize(self.raw(30,"5902","useradd",dstuser="CaseTest")))
        self.assertEqual(len(report["evidence"]),2)
        self.assertEqual(report["trigger_index"],0)

    def test_device_query_scoped_and_zero_distinct(self):
        self.svc.agent.devices={"firewall":{"name":"site-fw","agent_id":"009"}}
        r = {"backend":"indexer","recommendations":[]}
        with patch.object(self.svc.agent,"archive",return_value=([],False)) as read:
            login = normalize(self.login(1))
            self.svc.agent.network(login,r,[login])
        self.assertEqual(read.call_args.args[0],[{"term":{"agent.id":"009"}},{"terms":{"data.srcip":["192.0.2.30"]}}])
        self.assertIn("零匹配",r["recommendations"][2]["availability"])
        self.assertEqual(r["recommendations"][1]["availability"],"未接入")

    def run_model(self, answers):
        e = normalize(self.seed())
        report = self.svc.report(e)
        report["backend"]="indexer"
        with patch.dict(os.environ,{"DEEPSEEK_API_KEY":"test-placeholder"}), patch(
                "deepseek.complete", side_effect=answers) as call, patch.object(
                self.svc.agent,"archive",return_value=([],False)) as archive:
            self.svc.agent.assess(e,report)
        self.assertEqual(call.call_count,len(answers))
        transmitted = json.dumps(call.call_args.args[2],ensure_ascii=False)
        for private in ("private-host","CaseTest","192.0.2.","private-command","test-placeholder"):
            self.assertNotIn(private,transmitted)
        return report,archive.call_count

    def test_ai_tools_and_validated_evidence(self):
        result,n = self.run_model([({"action":"同账号历史登录"},200),
            ({"action":"finish","risk":"优先核查","check":1,"hypothesis":1,"evidence":[2,3,4]},300)])
        self.assertEqual(result["analysis_mode"],"deepseek-flash")
        self.assertEqual(n,1)
        self.assertEqual(result["tokens"],500)
        self.assertEqual(len(result["ai_evidence"]),3)

    def test_reject_invalid_plan_repetition_and_fake_evidence(self):
        step = ({"action":"同账号历史登录"},200)
        fake = ({"action":"finish","risk":"待核实","check":1,"hypothesis":1,"evidence":[99]},200)
        for answers, count in [([({"action":"other"},80)],0),([step,step],1),([step,fake],1),
                               ([step,({"action":"主机近一天采集状态"},100),({"action":"主机近一小时配置变更"},100)],2),
                               ([TimeoutError()],0)]:
            result,n = self.run_model(answers)
            self.assertEqual(n,count)
            self.assertEqual(result["analysis_mode"],"rules_fallback")
            self.assertEqual(len(result["evidence"]),4)
