# On-call runbook

## A rule is blocking real customers
1. Stop the damage first: set the rule to count in the WAF console. One click, no deploy.
2. Confirm it stopped: origin 403s fall within a minute. Check sampled requests for the rule.
3. Write it down: `wafctl rollback rollout.json <rule> --change <id>`, open the PR, apply. Git now matches the console.
4. Find the false positive: `wafctl count-report` on the window before the change, or query 3 in `queries/`.
5. Fix it with a scope-down or `--keep-count <inner rule>`, then run the gate again before promoting.

## Attack in progress
1. Identify: `wafctl summary` for top blocked IPs and URIs, query 4 and 5 in `queries/`.
2. Single source or a few: add the CIDR to `blocked_cidrs`. Emergency change, one rule only.
3. Many sources on one path: tighten that path's rate limit (count first if you have time, block if you do not).
4. Login or sign-up abuse: check ATP and ACFP labels in the summary, move that group from count to block through the gate.
5. Volumetric: check Shield Advanced and the Shield event dashboard, escalate to the AWS Support Shield Response Team if subscribed.

## Emergency change
Verbal approval from the on-call security lead, change record written within one business day. Scope is one rule or one IP block.
`wafctl change <rule> --kind emergency --change <id>` writes the record.

## Weekly
- `wafctl lint rollout.json --strict`: no rule sits in count past 30 days.
- Firewall Manager compliance report: non-compliant resources, then decide whether to turn on remediation.
- Review sampled requests for rules in block that hit unusual paths.
