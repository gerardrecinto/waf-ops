"""Synthetic WAF logs so the tool runs with no AWS account. Deterministic for a seed.

The shape follows the documented WAF log format. The traffic is invented: a legitimate baseline plus
OWASP-style attacks, bot and account fraud labels, and one realistic false positive (large uploads
tripping SizeRestrictions_BODY while that rule is in count mode)."""
import json
import random

BASE = 1_760_000_000
ACCOUNTS = ("111111111111", "222222222222")
LEGIT_URIS = ("/", "/products", "/api/items", "/cart", "/checkout")


def _rec(t, ip, uri, method, action, account, term=None, term_type=None, group=None, inner=None,
         counts=(), labels=(), args=""):
    rec = {
        "timestamp": int(t * 1000),
        "formatVersion": 1,
        "webaclId": f"arn:aws:wafv2:us-west-2:{account}:regional/webacl/edge/abc",
        "terminatingRuleId": term or "Default_Action",
        "terminatingRuleType": term_type or "REGULAR",
        "action": action,
        "ruleGroupList": [],
        "rateBasedRuleList": [],
        "nonTerminatingMatchingRules": [],
        "httpRequest": {"clientIp": ip, "country": "US", "uri": uri, "args": args,
                        "httpMethod": method, "httpVersion": "HTTP/1.1", "requestId": f"r{int(t * 1000)}"},
        "labels": [{"name": n} for n in labels],
    }
    if group and inner and action == "BLOCK":
        rec["ruleGroupList"].append({"ruleGroupId": f"AWS#{group}", "terminatingRule": {"ruleId": inner, "action": "BLOCK"},
                                     "nonTerminatingMatchingRules": [], "excludedRules": None})
    by_group = {}
    for g, r in counts:
        by_group.setdefault(g, []).append({"ruleId": r, "action": "COUNT"})
    for g, rules in by_group.items():
        rec["ruleGroupList"].append({"ruleGroupId": f"AWS#{g}", "terminatingRule": None,
                                     "nonTerminatingMatchingRules": rules, "excludedRules": None})
    return rec


def generate(seed=7, days=14, per_day=600):
    rng = random.Random(seed)
    out = []
    span = days * 86400

    def when():
        return BASE + rng.random() * span

    def acct(i):
        return ACCOUNTS[i % 2]

    pool = [f"198.51.{i // 250}.{i % 250 + 1}" for i in range(300)]
    for _ in range(days * per_day):
        i = rng.randrange(len(pool))
        out.append(_rec(when(), pool[i], rng.choice(LEGIT_URIS), "GET", "ALLOW", acct(i)))

    # False positive: 40 real customers upload files, SizeRestrictions_BODY matches in count mode.
    for i in range(40):
        for _ in range(3):
            out.append(_rec(when(), pool[i], "/api/upload", "POST", "ALLOW", acct(i),
                            counts=[("AWSManagedRulesCommonRuleSet", "SizeRestrictions_BODY")]))

    # XSS from 3 clients, Common rule set in count mode.
    for n in range(60):
        out.append(_rec(when(), f"203.0.113.{n % 3 + 1}", "/search", "GET", "ALLOW", acct(n),
                        counts=[("AWSManagedRulesCommonRuleSet", "CrossSiteScripting_QUERYARGUMENTS")],
                        args="q=<script>alert(1)</script>"))

    # SQL injection, SQLi group already in block.
    for n in range(50):
        out.append(_rec(when(), f"203.0.113.{n % 2 + 10}", "/products", "GET", "BLOCK", acct(n),
                        term="AWSManagedRulesSQLiRuleSet", term_type="MANAGED_RULE_GROUP",
                        group="AWSManagedRulesSQLiRuleSet", inner="SQLi_QUERYARGUMENTS", args="id=1' OR '1'='1"))

    # Log4Shell probes, KnownBadInputs in block.
    for n in range(20):
        out.append(_rec(when(), f"203.0.113.{n % 2 + 20}", "/", "GET", "BLOCK", acct(n),
                        term="AWSManagedRulesKnownBadInputsRuleSet", term_type="MANAGED_RULE_GROUP",
                        group="AWSManagedRulesKnownBadInputsRuleSet", inner="Log4JRCE_HEADER"))

    # One client hammering the API, rate rule in block.
    for _ in range(80):
        out.append(_rec(when(), "203.0.113.30", "/api/items", "GET", "BLOCK", ACCOUNTS[0],
                        term="api-rate-limit", term_type="RATE_BASED"))

    # Scripted clients, Bot Control in count.
    bot = "awswaf:managed:aws:bot-control:bot:category:http_library"
    for n in range(100):
        out.append(_rec(when(), f"192.0.2.{n % 8 + 1}", "/products", "GET", "ALLOW", acct(n),
                        counts=[("AWSManagedRulesBotControlRuleSet", "CategoryHttpLibrary")], labels=[bot]))

    # Credential stuffing on the login path, ATP in count.
    atp = "awswaf:managed:aws:atp:aggregate:volumetric:ip:high"
    for n in range(90):
        out.append(_rec(when(), f"192.0.2.{n % 6 + 50}", "/login", "POST", "ALLOW", acct(n),
                        counts=[("AWSManagedRulesATPRuleSet", "VolumetricIpHigh")], labels=[atp]))

    # Fake account creation on the sign-up path, ACFP in count.
    acfp = "awswaf:managed:aws:acfp:aggregate:volumetric:ip:high"
    for n in range(40):
        out.append(_rec(when(), f"192.0.2.{n % 5 + 80}", "/signup", "POST", "ALLOW", acct(n),
                        counts=[("AWSManagedRulesACFPRuleSet", "VolumetricIpHigh")], labels=[acfp]))

    # Known-bad IPs, reputation list in count.
    rep = "awswaf:managed:aws:amazon-ip-list:AWSManagedIPReputationList"
    for n in range(30):
        out.append(_rec(when(), f"192.0.2.{n % 4 + 100}", "/", "GET", "ALLOW", acct(n),
                        counts=[("AWSManagedRulesAmazonIpReputationList", "AWSManagedIPReputationList")], labels=[rep]))

    out.sort(key=lambda r: r["timestamp"])
    return out


def write(path, **kwargs):
    with open(path, "w", encoding="utf-8") as f:
        for rec in generate(**kwargs):
            f.write(json.dumps(rec) + "\n")
