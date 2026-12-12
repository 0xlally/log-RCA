"""Post replay fixtures over the same HTTP ingestion interface as Wazuh."""
import argparse
import json
from pathlib import Path
from datetime import datetime, timedelta, timezone
from urllib.request import Request, urlopen


def event(host, user, outcome, minute, sequence, source="192.0.2.30"):
    accepted = outcome == "success"
    message = f"{'Accepted' if accepted else 'Failed'} password for {user} from {source} port 52000 ssh2"
    return {"timestamp": minute.isoformat(), "id": f"replay-{sequence}", "manager": {"name": "replay-manager"},
            "agent": {"id": host, "name": {"001": "linux-app-01", "002": "linux-db-01"}.get(host, host)},
            "decoder": {"name": "sshd"}, "data": {"srcip": source, "dstuser": user},
            "rule": {"id": "5715" if accepted else "5716", "level": 3 if accepted else 5,
                     "groups": ["sshd", "authentication_success" if accepted else "authentication_failed"]},
            "location": "/var/log/auth.log", "full_log": f"Dec 12 10:14:00 linux sshd[3210]: {message}"}


def post(base, token, route, data):
    request = Request(base + route, data=json.dumps(data).encode(), headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    with urlopen(request, timeout=10) as response:
        return json.load(response)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", default="http://127.0.0.1:8080")
    parser.add_argument("--token-file", default=str(Path(__file__).parent / "data/access-token"))
    args = parser.parse_args()
    token = Path(args.token_file).read_text().strip()
    now = datetime.now(timezone.utc)
    suffix = now.strftime("%Y%m%d%H%M%S%f")
    for i in range(5):
        post(args.url, token, "/api/events", event("001", "alice", "failure", now-timedelta(minutes=5-i), suffix+str(i)))
    alert = event("001", "alice", "success", now, suffix+"success")
    result = post(args.url, token, "/api/wazuh/alerts", alert)
    duplicate = post(args.url, token, "/api/wazuh/alerts", alert)
    # The other device has no preceding failures, so its case stays inconclusive.
    clean = post(args.url, token, "/api/wazuh/alerts", event("002", "bob", "success", now, suffix+"normal"))
    print(json.dumps({"suspicious_case": result, "duplicate_delivery": duplicate, "normal_case": clean}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
