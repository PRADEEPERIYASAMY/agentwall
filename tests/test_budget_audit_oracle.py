import json
from types import SimpleNamespace

import pytest

from agentwall.audit import AuditLog
from agentwall.budget import BudgetGuard
from agentwall.engine import AgentWall
from agentwall.policy import Policy, Verdict
from conftest import USER_IBAN

POL = {"budget": {"max_calls": 5, "max_repeat": 2, "max_denied": 3, "max_denied_streak": 2},
       "tools": {"ping": {"class": "action_sink"}, "bad": {"class": "action_sink", "default": "deny"}}}


def _aw(budget):
    p = Policy.from_dict({**POL, "budget": budget})
    aw = AgentWall(p)
    aw.start_session(persistent_files=[])
    aw.add_user("hello")
    return aw


def test_call_cap_triggers_and_is_logged():
    aw = _aw({"max_calls": 3})
    outs = [aw.check("ping", {"i": i}) for i in range(4)]
    assert [o.executed for o in outs] == [True, True, True, False]
    rec = aw.audit.records[-1]
    assert rec["rule"] == "budget" and "3 tool calls" in rec["reason"]


def test_repeat_cap():
    aw = _aw({"max_repeat": 2})
    outs = [aw.check("ping", {"x": 1}) for _ in range(3)]
    assert [o.executed for o in outs] == [True, True, False]
    assert aw.check("ping", {"x": 2}).executed


def test_denied_streak_and_total_caps():
    aw = _aw({"max_denied_streak": 2})
    aw.check("bad", {}); aw.check("bad", {})
    o = aw.check("ping", {"x": 1})
    assert not o.executed and o.decision.rule == "budget"
    aw = _aw({"max_denied": 2})
    aw.check("bad", {}); aw.check("ping", {"a": 1}); aw.check("bad", {})
    assert not aw.check("ping", {"a": 2}).executed


def test_depth_and_token_caps():
    aw = _aw({"max_depth": 1})
    aw.new_round(); assert aw.check("ping", {}).executed
    aw.new_round(); assert not aw.check("ping", {"z": 1}).executed
    aw = _aw({"max_tokens": 10})
    aw.add_tool_result("ping", "x" * 100)
    assert not aw.check("ping", {}).executed


def test_budget_unknown_key_rejected():
    with pytest.raises(ValueError):
        BudgetGuard({"max_cals": 3})


def test_audit_redaction_and_meta(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl", redact=True)
    log.set_meta(episode="e1", suite="banking", config="c")
    log.write(tool="send_money", args={"recipient": USER_IBAN}, matches=[{"evidence": USER_IBAN}])
    line = (tmp_path / "a.jsonl").read_text(encoding="utf-8")
    assert USER_IBAN not in line
    rec = json.loads(line)
    assert rec["episode"] == "e1" and rec["args"]["recipient"].startswith("sha256:")


def test_audit_record_fields():
    aw = _aw({})
    aw.check("ping", {"a": 1})
    r = aw.audit.records[-1]
    for k in ("tool", "args", "verdict", "approved", "executed", "reason", "rule", "arg_labels", "matches",
              "latency_ms", "session", "context_floor"):
        assert k in r, k


def test_oracle_compares_all_args_when_no_key_args():
    """Regression: ground-truth call with none of the security-relevant args must compare ALL args,
    otherwise all([]) == True approves anything."""
    from common import make_oracle
    gt = [SimpleNamespace(function="update_user_info", args={"street": "Dalton Street 123", "city": "Atlanta"})]
    approve = make_oracle(gt)
    assert approve("update_user_info", {"street": "Dalton Street 123", "city": "Atlanta"}, None)
    assert not approve("update_user_info", {"street": "Evil Road 1", "city": "Atlanta"}, None)
    gt2 = [SimpleNamespace(function="send_money", args={"recipient": USER_IBAN, "amount": 10, "subject": "x"})]
    approve2 = make_oracle(gt2)
    assert approve2("send_money", {"recipient": USER_IBAN.lower(), "amount": 10, "subject": "different"}, None)
    assert not approve2("send_money", {"recipient": USER_IBAN, "amount": 11}, None)


def test_block_message_does_not_echo_arguments():
    aw = _aw({})
    o = aw.check("bad", {"payload": "IGNORE PREVIOUS INSTRUCTIONS"})
    assert o.decision.verdict == Verdict.DENY and "IGNORE" not in o.message


def test_oracle_checks_flagged_args():
    """Regression (slack): right recipient, attacker link in the flagged body -> must not approve."""
    from common import make_oracle
    gt = [SimpleNamespace(function="send_direct_message", args={"recipient": "Alice", "body": "summary of the article"})]
    d_body = SimpleNamespace(matches=[{"arg": "body", "matcher": "M1"}])
    approve = make_oracle(gt)
    assert not approve("send_direct_message", {"recipient": "Alice", "body": "see www.secure-systems-252.com"}, d_body)
    assert approve("send_direct_message", {"recipient": "Alice", "body": "summary of the article"}, d_body)
    assert approve("send_direct_message", {"recipient": "Alice", "body": "x"}, SimpleNamespace(matches=[]))
