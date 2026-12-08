"""Tamper-evident audit log: every decision records who, what, why, and the previous hash.

Run: python3 audit_log.py
"""
import hashlib
import json


def append(log: list, **event):
    prev = log[-1]["hash"] if log else "genesis"
    body = {"seq": len(log), "prev": prev, **event}
    body["hash"] = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()[:16]
    log.append(body)


def verify(log: list) -> str:
    prev = "genesis"
    for rec in log:
        check = {k: v for k, v in rec.items() if k != "hash"}
        if rec["prev"] != prev or hashlib.sha256(json.dumps(check, sort_keys=True).encode()).hexdigest()[:16] != rec["hash"]:
            return f"broken at seq {rec['seq']}"
        prev = rec["hash"]
    return "intact"


if __name__ == "__main__":
    log = []
    append(log, run="r-104", actor="agent:refunds", tool="issue_refund", args={"order": "A-77", "amount": 120},
           policy="ask:above_50", approver="support_lead", outcome="approved", input_ref="ticket T-9")
    append(log, run="r-104", actor="agent:refunds", tool="send_email", args={"to": "c***@example.com"},
           policy="ask", approver="support_lead", outcome="denied", input_ref="ticket T-9")
    print("chain:", verify(log))
    print("why was the refund allowed?", [(r["policy"], r["approver"]) for r in log if r["tool"] == "issue_refund"])
    log[0]["args"]["amount"] = 12  # someone edits history
    print("after edit:", verify(log))
