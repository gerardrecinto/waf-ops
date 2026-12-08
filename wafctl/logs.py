"""Read AWS WAF logs (JSON lines, plain or gzip) and pull out the fields the analysis needs."""
import gzip
import json
import sys


def read_logs(paths):
    """Yield one dict per log line. '-' reads stdin. Bad lines are skipped and counted in read_logs.skipped."""
    read_logs.skipped = 0
    for path in paths:
        if path == "-":
            handle = sys.stdin
        elif path.endswith(".gz"):
            handle = gzip.open(path, "rt", encoding="utf-8")
        else:
            handle = open(path, encoding="utf-8")
        with handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    yield json.loads(line)
                except json.JSONDecodeError:
                    read_logs.skipped += 1


read_logs.skipped = 0


def ts(rec):
    """Epoch seconds. WAF logs milliseconds."""
    return rec.get("timestamp", 0) / 1000.0


def account(rec):
    """Account id from the web ACL ARN: arn:aws:wafv2:region:ACCOUNT:scope/webacl/name/id."""
    parts = str(rec.get("webaclId", "")).split(":")
    return parts[4] if len(parts) > 4 else "unknown"


def client_ip(rec):
    return rec.get("httpRequest", {}).get("clientIp", "unknown")


def uri(rec):
    return rec.get("httpRequest", {}).get("uri", "")


def group_name(group_id):
    """'AWS#AWSManagedRulesCommonRuleSet' -> 'AWSManagedRulesCommonRuleSet'."""
    return str(group_id).split("#")[-1]


def terminating_rule(rec):
    """Canonical 'group/rule' key for the rule that ended the request, or None when the default action ran."""
    top = rec.get("terminatingRuleId")
    if not top or top == "Default_Action":
        return None
    for group in rec.get("ruleGroupList") or []:
        term = group.get("terminatingRule")
        if term and term.get("ruleId"):
            return f"{group_name(group['ruleGroupId'])}/{term['ruleId']}"
    return top


def count_matches(rec):
    """Rules that matched in COUNT mode (they did not stop the request). Returns a set of 'group/rule' keys.

    Covers a whole group in count (override_action count), single rules overridden to count, and
    top-level custom or rate rules in count."""
    found = set()
    for group in rec.get("ruleGroupList") or []:
        gname = group_name(group.get("ruleGroupId", ""))
        for rule in group.get("nonTerminatingMatchingRules") or []:
            if rule.get("action") == "COUNT":
                found.add(f"{gname}/{rule['ruleId']}")
        for rule in group.get("excludedRules") or []:
            if rule.get("exclusionType") == "EXCLUDED_AS_COUNT":
                found.add(f"{gname}/{rule['ruleId']}")
    for rule in rec.get("nonTerminatingMatchingRules") or []:
        if rule.get("action") == "COUNT":
            found.add(rule["ruleId"])
    return found


def labels(rec):
    return [lab.get("name", "") for lab in rec.get("labels") or []]
