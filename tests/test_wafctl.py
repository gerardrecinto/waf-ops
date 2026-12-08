import json
from datetime import date

import pytest

from wafctl import analyze, change, cli, gate, logs, rollout, sample


@pytest.fixture(scope="module")
def recs():
    return sample.generate()


@pytest.fixture(scope="module")
def report(recs):
    return analyze.count_report(recs)


def test_sample_is_deterministic():
    assert sample.generate(seed=1) == sample.generate(seed=1)
    assert sample.generate(seed=1) != sample.generate(seed=2)


def test_summary_counts_blocks_and_accounts(recs):
    s = analyze.summary(recs)
    assert s["actions"]["BLOCK"] == 150
    assert dict(s["blocking_rules"])["api-rate-limit"] == 80
    assert set(s["accounts"]) == {"111111111111", "222222222222"}
    assert s["label_families"] == {"acfp": 40, "atp": 90, "bot-control": 100, "ip-reputation": 30}


def test_count_matches_reads_groups_overrides_and_toplevel():
    rec = {
        "ruleGroupList": [
            {"ruleGroupId": "AWS#G", "nonTerminatingMatchingRules": [{"ruleId": "A", "action": "COUNT"}],
             "excludedRules": [{"ruleId": "B", "exclusionType": "EXCLUDED_AS_COUNT"}]},
        ],
        "nonTerminatingMatchingRules": [{"ruleId": "rate-x", "action": "COUNT"}, {"ruleId": "other", "action": "ALLOW"}],
    }
    assert logs.count_matches(rec) == {"G/A", "G/B", "rate-x"}


def test_terminating_rule_resolves_group_and_default():
    assert logs.terminating_rule({"terminatingRuleId": "Default_Action"}) is None
    rec = {"terminatingRuleId": "G", "ruleGroupList": [{"ruleGroupId": "AWS#G", "terminatingRule": {"ruleId": "R"}}]}
    assert logs.terminating_rule(rec) == "G/R"
    assert logs.terminating_rule({"terminatingRuleId": "api-rate-limit"}) == "api-rate-limit"


def test_gate_passes_concentrated_attack_and_fails_broad_false_positive(report):
    th = gate.Thresholds()
    by_rule = {r["rule"]: r for r in gate.evaluate_group("AWSManagedRulesCommonRuleSet", report, th)}
    assert by_rule["AWSManagedRulesCommonRuleSet/CrossSiteScripting_QUERYARGUMENTS"]["ok"]
    fp = by_rule["AWSManagedRulesCommonRuleSet/SizeRestrictions_BODY"]
    assert not fp["ok"]
    assert "/api/upload" in " ".join(fp["reasons"])


def test_gate_needs_enough_logs():
    short = {"total": 5000, "days": 2.0, "unique_ips": 10, "rules": {}}
    r = gate.evaluate_group("AWSManagedRulesSQLiRuleSet", short, gate.Thresholds())[0]
    assert not r["ok"] and "2.0 days" in r["reasons"][0]
    tiny = {"total": 10, "days": 14.0, "unique_ips": 3, "rules": {}}
    assert not gate.evaluate_group("X", tiny, gate.Thresholds())[0]["ok"]


def test_gate_rate_threshold():
    rep = {"total": 10000, "days": 14, "unique_ips": 50,
           "rules": {"G/R": {"matches": 900, "would_block": 900, "unique_ips": 3, "top_uri": "/", "top_uri_share": 1.0}}}
    r = gate.evaluate("G/R", rep["rules"]["G/R"], rep, gate.Thresholds())
    assert not r["ok"] and "9.00%" in r["reasons"][0]


@pytest.fixture
def rollout_file(tmp_path):
    data = {
        "managed_rule_groups": {
            "AWSManagedRulesCommonRuleSet": {"priority": 20, "mode": "count", "since": "2026-12-01"},
            "AWSManagedRulesSQLiRuleSet": {"priority": 40, "mode": "block", "change": "CHG1"},
        },
        "rate_limits": {"api": {"priority": 5, "mode": "block", "change": "CHG2"}},
        "atp": {"enabled": True, "priority": 60, "mode": "count", "since": "2026-12-01"},
    }
    p = tmp_path / "rollout.json"
    p.write_text(json.dumps(data))
    return str(p)


def test_promote_blocks_when_gate_fails_without_keep_count(tmp_path, rollout_file, capsys):
    logf = tmp_path / "l.jsonl"
    sample.write(str(logf))
    rc = cli.main(["promote", rollout_file, "AWSManagedRulesCommonRuleSet", str(logf), "--change", "CHG9"])
    assert rc == 1
    assert rollout.find(rollout.load(rollout_file), "AWSManagedRulesCommonRuleSet")["mode"] == "count"


def test_promote_with_keep_count_writes_override(tmp_path, rollout_file):
    logf = tmp_path / "l.jsonl"
    sample.write(str(logf))
    rc = cli.main(["promote", rollout_file, "AWSManagedRulesCommonRuleSet", str(logf), "--change", "CHG9",
                   "--keep-count", "SizeRestrictions_BODY"])
    assert rc == 0
    entry = rollout.find(rollout.load(rollout_file), "AWSManagedRulesCommonRuleSet")
    assert entry["mode"] == "block" and entry["change"] == "CHG9"
    assert entry["action_overrides"] == {"SizeRestrictions_BODY": "count"}


def test_promote_dry_run_does_not_write(tmp_path, rollout_file):
    logf = tmp_path / "l.jsonl"
    sample.write(str(logf))
    cli.main(["promote", rollout_file, "AWSManagedRulesATPRuleSet", str(logf), "--change", "CHG9", "--dry-run"])
    assert rollout.load(rollout_file)["atp"]["mode"] == "count"


def test_promote_single_instance_group_atp(tmp_path, rollout_file):
    logf = tmp_path / "l.jsonl"
    sample.write(str(logf))
    assert cli.main(["promote", rollout_file, "AWSManagedRulesATPRuleSet", str(logf), "--change", "CHG9"]) == 0
    assert rollout.load(rollout_file)["atp"]["mode"] == "block"


def test_rollback_returns_to_count(rollout_file):
    assert cli.main(["rollback", rollout_file, "AWSManagedRulesSQLiRuleSet", "--change", "CHG10"]) == 0
    entry = rollout.find(rollout.load(rollout_file), "AWSManagedRulesSQLiRuleSet")
    assert entry["mode"] == "count" and entry["change"] == "CHG10"


def test_rollback_of_count_rule_is_an_error(rollout_file):
    assert cli.main(["rollback", rollout_file, "AWSManagedRulesCommonRuleSet", "--change", "CHG10"]) == 2


def test_unknown_rule_is_an_error(rollout_file):
    assert cli.main(["rollback", rollout_file, "Nope", "--change", "CHG10"]) == 2


def test_lint_catches_duplicate_priority_missing_change_and_stale_count():
    data = {
        "managed_rule_groups": {
            "A": {"priority": 1, "mode": "block"},
            "B": {"priority": 1, "mode": "count", "since": "2026-01-01"},
        }
    }
    errors, warnings = rollout.lint(data, today=date(2026, 12, 8))
    assert any("priority 1 already used" in e for e in errors)
    assert any("needs a change record" in e for e in errors)
    assert any("in count for" in w for w in warnings)
    assert any("no rate limit" in w for w in warnings)


def test_lint_example_rollout_is_clean():
    errors, _ = rollout.lint(rollout.load("examples/regional/rollout.json"), today=date(2026, 12, 8))
    assert errors == []


def test_change_record_has_rollback_and_evidence(report):
    results = gate.evaluate_group("AWSManagedRulesCommonRuleSet", report, gate.Thresholds())
    text = change.render("AWSManagedRulesCommonRuleSet", "promote", "CHG77", gate_results=results,
                         keep_count=["SizeRestrictions_BODY"])
    for needle in ("CHG77", "## Rollback plan", "## Implementation plan", "SizeRestrictions_BODY", "| fail |", "| pass |"):
        assert needle in text
    assert "## Emergency change" not in text
    assert "## Emergency change" in change.render("X", "promote", "CHG78", kind="emergency")


def test_no_em_dashes_in_generated_text():
    assert "—" not in change.render("X", "rollback", "CHG1", kind="emergency")


def test_bad_lines_are_counted_not_fatal(tmp_path):
    p = tmp_path / "x.jsonl"
    p.write_text('{"a":1}\nnot json\n\n{"b":2}\n')
    assert len(list(logs.read_logs([str(p)]))) == 2
    assert logs.read_logs.skipped == 1
