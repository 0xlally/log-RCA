"""Copy completed reports from a SQLite backup, without merging host identities."""
import argparse
import json
from pathlib import Path
import sqlite3
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from server import Service


def restore(snapshot, destination):
    source = sqlite3.connect(snapshot.resolve().as_uri()+"?mode=ro", uri=True)
    source.row_factory = sqlite3.Row
    count = 0
    try:
        if source.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise ValueError("Invalid snapshot")
        service = Service(destination)
        with service.connect() as db:
            for row in source.execute("SELECT * FROM cases WHERE state IN ('review','inconclusive')"):
                event = json.loads(row["event"])
                event["origin"] = "历史只读"
                report = json.loads(row["report"])
                report["coverage"] = "原实验机快照，仅保留报告内的证据。索引引用属于原环境。"
                count += db.execute("""INSERT OR IGNORE INTO cases(id,event,report,state,attempts,updated)
                    VALUES(?,?,?,?,?,?)""", (row["id"], json.dumps(event), json.dumps(report),
                                             row["state"], row["attempts"], row["updated"])).rowcount
    finally:
        source.close()
    return count


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("snapshot", type=Path)
    args = parser.parse_args()
    print("Imported read-only cases:", restore(args.snapshot, HERE/"runtime/investigation-data/investigation.db"))
