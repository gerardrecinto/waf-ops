"""rollout.json: one file that Terraform reads and wafctl edits, so the count to block history is in git."""
import json
from datetime import date

SECTIONS = ("managed_rule_groups", "rate_limits")
# Single-instance managed groups. The key is also the rule name WAF logs.
SINGLES = {
    "bot_control": "AWSManagedRulesBotControlRuleSet",
    "atp": "AWSManagedRulesATPRuleSet",
    "acfp": "AWSManagedRulesACFPRuleSet",
}
MODES = ("count", "block")


def load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def save(path, data):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
        f.write("\n")


def entries(data):
    """Yield (section, name, entry) for every rule that has a mode."""
    for section in SECTIONS:
        for name, entry in (data.get(section) or {}).items():
            yield section, name, entry
    for key, name in SINGLES.items():
        entry = data.get(key)
        if entry and entry.get("enabled"):
            yield key, name, entry


def find(data, name):
    for section, n, entry in entries(data):
        if n == name:
            return entry
    raise KeyError(f"{name} is not in rollout.json")


def promote(data, name, change, keep_count=(), today=None):
    entry = find(data, name)
    if entry["mode"] != "count":
        raise ValueError(f"{name} is already {entry['mode']}")
    entry["mode"] = "block"
    entry["change"] = change
    entry["since"] = (today or date.today()).isoformat()
    if keep_count:
        overrides = entry.setdefault("action_overrides", {})
        for inner in keep_count:
            overrides[inner] = "count"
    return entry


def rollback(data, name, change, today=None):
    entry = find(data, name)
    if entry["mode"] != "block":
        raise ValueError(f"{name} is already {entry['mode']}")
    entry["mode"] = "count"
    entry["change"] = change
    entry["since"] = (today or date.today()).isoformat()
    return entry


def lint(data, today=None, max_count_days=30):
    """Return (errors, warnings). Errors fail CI."""
    today = today or date.today()
    errors, warnings = [], []
    seen = {}
    for section, name, entry in entries(data):
        if entry.get("mode") not in MODES:
            errors.append(f"{name}: mode must be count or block")
        prio = entry.get("priority")
        if prio is None:
            errors.append(f"{name}: missing priority")
        elif prio in seen:
            errors.append(f"{name}: priority {prio} already used by {seen[prio]}")
        else:
            seen[prio] = name
        if entry.get("mode") == "block" and not entry.get("change"):
            errors.append(f"{name}: block mode needs a change record id in 'change'")
        if entry.get("mode") == "count":
            since = entry.get("since")
            if not since:
                warnings.append(f"{name}: count mode without a 'since' date, cannot tell how long it has been monitoring")
            else:
                age = (today - date.fromisoformat(since)).days
                if age > max_count_days:
                    warnings.append(f"{name}: in count for {age} days, promote it or remove it")
    if not data.get("rate_limits"):
        warnings.append("no rate limit rule defined")
    return errors, warnings
