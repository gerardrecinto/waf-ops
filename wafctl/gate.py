"""Count to block gate. Decides, rule by rule, whether the logs support flipping a rule to block.

The gate is deliberately conservative and explainable. It cannot tell a botnet from a busy legitimate
endpoint, so a rule that matches many distinct clients fails and needs a human to look, then either
a scope-down, a count override for that one rule, or an accepted risk."""
from dataclasses import dataclass


@dataclass
class Thresholds:
    min_days: float = 7.0
    min_requests: int = 1000
    max_unique_ips: int = 10      # a rule matching more clients than this is "broad": review before blocking
    max_block_rate: float = 0.05  # would-block share of all traffic


def evaluate(rule, stats, report, th):
    """Return {'rule', 'ok', 'reasons'} for one 'group/rule' key. stats is None when the rule never matched."""
    reasons = []
    if report["days"] < th.min_days:
        reasons.append(f"only {report['days']:.1f} days of logs, need {th.min_days:g}")
    if report["total"] < th.min_requests:
        reasons.append(f"only {report['total']} requests, need {th.min_requests}")
    if stats is None:
        return {"rule": rule, "ok": not reasons, "reasons": reasons or ["no matches in window"]}

    rate = stats["would_block"] / report["total"] if report["total"] else 0.0
    if stats["unique_ips"] > th.max_unique_ips:
        msg = f"{stats['unique_ips']} distinct clients matched, over {th.max_unique_ips}: likely legitimate traffic"
        if stats["top_uri_share"] >= 0.5:
            msg += f"; {stats['top_uri_share']:.0%} on {stats['top_uri']}, scope it down or keep this rule in count"
        reasons.append(msg)
    if rate > th.max_block_rate:
        reasons.append(f"would newly block {rate:.2%} of traffic, over {th.max_block_rate:.2%}")
    return {"rule": rule, "ok": not reasons, "reasons": reasons or [f"{stats['matches']} matches from {stats['unique_ips']} clients, concentrated"]}


def evaluate_group(group, report, th):
    """Evaluate every inner rule of a managed group seen in count mode. A group with no matches at all
    is evaluated on window and volume alone."""
    results = [
        evaluate(key, stats, report, th)
        for key, stats in sorted(report["rules"].items())
        if key == group or key.startswith(group + "/")
    ]
    if not results:
        results = [evaluate(group, None, report, th)]
    return results
