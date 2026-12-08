# waf-ops

**Live site: [https://gerardrecinto.github.io/waf-ops/](https://gerardrecinto.github.io/waf-ops/)**

AWS WAF as code and as an operation: Terraform for Web ACLs and Firewall Manager, plus a log tool that decides when a rule is safe to move from count to block and writes the change record for it.

```
python3 -m wafctl sample /tmp/waf.jsonl                       # synthetic logs, no AWS account
python3 -m wafctl count-report /tmp/waf.jsonl                 # what each count-mode rule matched
python3 -m wafctl gate AWSManagedRulesCommonRuleSet /tmp/waf.jsonl
python3 -m wafctl promote examples/regional/rollout.json AWSManagedRulesCommonRuleSet /tmp/waf.jsonl \
    --change CHG0002001 --keep-count SizeRestrictions_BODY    # flips the rule, leaves the false positive in count
python3 -m wafctl change AWSManagedRulesCommonRuleSet --change CHG0002001 --logs /tmp/waf.jsonl
```

Python 3 standard library only. Terraform parts need OpenTofu or Terraform 1.5+.

## How it works

`rollout.json` holds every rule and its mode (count or block). Terraform reads it, `wafctl` edits it. Moving a rule to block is a pull request that carries the evidence and a change id, and moving it back is the same one-line change.

The gate reads WAF logs and checks each rule in count mode: at least 7 days and 1,000 requests, fewer than 10 distinct clients matching, and under 5% of traffic newly blocked. A rule matching many clients is probably legitimate traffic. The sample data has one: 40 customers uploading files trip `SizeRestrictions_BODY`, so the gate fails it and says which URI to scope down. Thresholds are flags.

## Job requirements to code

| Requirement | Where |
|---|---|
| Web ACLs, managed and custom rules, rule groups, rule action overrides, scope-down | `modules/web-acl` |
| Logging, redaction, log destination (CloudWatch, Firehose to Splunk, S3) | `modules/web-acl` |
| Traffic analysis, false positives, count to block | `wafctl count-report`, `gate`, `promote`, `queries/` |
| Splunk and CloudWatch Logs Insights | `queries/splunk.spl`, `queries/cloudwatch-insights.txt` |
| Firewall Manager across accounts and OUs | `modules/firewall-manager`, `examples/organization` |
| Bot Control, ATP, ACFP | `bot_control`, `atp`, `acfp` in `modules/web-acl`, label counts in `wafctl summary` |
| Change records, plan, validation, rollback, emergency change, CAB | `wafctl change`, `wafctl rollback`, `docs/RUNBOOK.md` |
| Terraform automation | all modules, plan-only tests with a mocked provider |
| Shield Advanced, Security Hub, GuardDuty, Config | `modules/security-services` |
| OWASP Top 10 and API security | table below |
| Python tooling | `wafctl` |
| On-call, incident response | `docs/RUNBOOK.md` |

| OWASP 2021 | Control |
|---|---|
| A01 Broken access control, A07 auth failures | ATP on the login path, rate limits |
| A03 Injection | `AWSManagedRulesSQLiRuleSet`, `AWSManagedRulesCommonRuleSet` (XSS, size limits) |
| A05 Misconfiguration | Config rules `ALB_WAF_ENABLED`, `WAFV2_LOGGING_ENABLED` |
| A06 Vulnerable components | `AWSManagedRulesKnownBadInputsRuleSet` (Log4Shell and similar) |
| A07 and API4 resource consumption | rate-based rules scoped to `/api` |
| Bots and fraud | Bot Control, ACFP, IP reputation list |

## Decisions

- **Count first, block after evidence.** Blocking on day one is faster to ship and eventually blocks a customer. Count costs a week and the log volume. Flip to block-first only for an active attack, through the emergency change path.
- **Firewall Manager baseline is report-only until the report is clean.** `remediation_enabled` is false by default, and `overrideCustomerWebACLAssociation` is false so application teams keep their own ACLs. Bot Control, ATP and ACFP stay per application because they need paths and field names that differ between apps and they cost extra per request.
- **Log every request by default.** The gate needs allowed traffic as the denominator. `log_keep_actions` trims it for cost once you no longer need that.
- **The gate is a heuristic, not a verdict.** It cannot tell a botnet from a busy legitimate endpoint, so broad matches go to a human.

## What is verified

- `python3 -m pytest tests`: 19 tests on the log parsing, gate, promotion, rollback, lint and change records.
- `tofu test` in each module: plan-only tests against a mocked AWS provider (count and block overrides, duplicate priorities, bad inputs, Bot Control, ATP and ACFP, Firewall Manager report-only, Config and Shield switches). CI runs them.
- `tofu validate` on both examples.

Not done: nothing here has been applied to a live AWS account or Organization, the Splunk and Logs Insights queries have not been run on real data, and the sample logs are synthetic. Firewall Manager needs an Organizations management account and a delegated administrator before `apply`.

## Layout

```
modules/web-acl/            Web ACL, rules, logging, association
modules/firewall-manager/   org-wide baseline policy
modules/security-services/  GuardDuty, Security Hub, Config rules, Shield Advanced
wafctl/                     log analysis, gate, rollout edits, change records
examples/                   regional ACL driven by rollout.json, organization baseline
queries/                    Splunk and CloudWatch Logs Insights
docs/RUNBOOK.md            on-call steps
```

Contributing: see [CONTRIBUTING.md](CONTRIBUTING.md). Good first issues are labelled.

MIT licensed.
