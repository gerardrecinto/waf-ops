"""Traffic analysis: summary and the count-mode report that feeds the promotion gate."""
from collections import Counter

from . import logs

FAMILIES = (
    ("bot-control", "awswaf:managed:aws:bot-control:"),
    ("atp", "awswaf:managed:aws:atp:"),
    ("acfp", "awswaf:managed:aws:acfp:"),
    ("ip-reputation", "awswaf:managed:aws:amazon-ip-list:"),
)


def _family(label):
    for name, prefix in FAMILIES:
        if label.startswith(prefix):
            return name
    return "other"


def summary(records, top=5):
    total = 0
    actions = Counter()
    rules = Counter()
    blocked_ips = Counter()
    blocked_uris = Counter()
    accounts = Counter()
    label_counts = Counter()
    first = last = None
    for rec in records:
        total += 1
        t = logs.ts(rec)
        first = t if first is None else min(first, t)
        last = t if last is None else max(last, t)
        action = rec.get("action", "UNKNOWN")
        actions[action] += 1
        accounts[logs.account(rec)] += 1
        for lab in logs.labels(rec):
            label_counts[lab] += 1
        if action == "BLOCK":
            rules[logs.terminating_rule(rec) or "unknown"] += 1
            blocked_ips[logs.client_ip(rec)] += 1
            blocked_uris[logs.uri(rec)] += 1
    families = Counter()
    for lab, n in label_counts.items():
        families[_family(lab)] += n
    return {
        "total": total,
        "days": round(((last or 0) - (first or 0)) / 86400.0, 2),
        "actions": dict(actions),
        "blocking_rules": rules.most_common(top),
        "blocked_ips": blocked_ips.most_common(top),
        "blocked_uris": blocked_uris.most_common(top),
        "accounts": dict(accounts),
        "label_families": dict(families),
        "top_labels": label_counts.most_common(top),
    }


def count_report(records):
    """For every rule that matched in count mode: how many requests, how many would newly be blocked,
    how many distinct clients, and where the matches concentrate.

    would_block counts matches on requests that were finally ALLOWed: those are the requests that
    flipping the rule to block would change."""
    total = 0
    first = last = None
    stats = {}
    all_ips = set()
    for rec in records:
        total += 1
        t = logs.ts(rec)
        first = t if first is None else min(first, t)
        last = t if last is None else max(last, t)
        ip = logs.client_ip(rec)
        all_ips.add(ip)
        for key in logs.count_matches(rec):
            s = stats.setdefault(key, {"matches": 0, "would_block": 0, "ips": set(), "uris": Counter()})
            s["matches"] += 1
            if rec.get("action") == "ALLOW":
                s["would_block"] += 1
            s["ips"].add(ip)
            s["uris"][logs.uri(rec)] += 1
    rules = {}
    for key, s in stats.items():
        top_uri, top_n = s["uris"].most_common(1)[0]
        rules[key] = {
            "matches": s["matches"],
            "would_block": s["would_block"],
            "unique_ips": len(s["ips"]),
            "top_uri": top_uri,
            "top_uri_share": round(top_n / s["matches"], 3),
        }
    return {
        "total": total,
        "days": ((last or 0) - (first or 0)) / 86400.0,
        "unique_ips": len(all_ips),
        "rules": rules,
    }
