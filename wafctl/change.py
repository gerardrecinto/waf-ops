"""Change record text for a rule promotion or rollback. Written so it can be pasted into a CAB ticket."""

QUERY_HINT = "queries/cloudwatch-insights.txt (count-mode matches by rule) or queries/splunk.spl"


def render(rule, action, change_id, kind="standard", gate_results=None, keep_count=()):
    to_mode, from_mode = ("block", "count") if action == "promote" else ("count", "block")
    emergency = kind == "emergency"
    lines = [
        f"# {change_id}: {rule} {from_mode} to {to_mode}" + (" (emergency)" if emergency else ""),
        "",
        "## What changes",
        f"- Rule: {rule}",
        f"- Mode: {from_mode} to {to_mode}",
    ]
    if keep_count:
        lines.append("- Stay in count: " + ", ".join(keep_count))
    lines += ["- Where: rollout.json in git, applied by Terraform to every Web ACL that reads it", ""]

    if gate_results:
        lines += ["## Evidence from the logs", "", "| Rule | Result | Why |", "|---|---|---|"]
        for r in gate_results:
            lines.append(f"| {r['rule']} | {'pass' if r['ok'] else 'fail'} | {'; '.join(r['reasons'])} |")
        lines.append("")

    lines += [
        "## Risk",
        "- Blocking real customers if the rule matches legitimate traffic. The evidence above is the control.",
        "- Blast radius is every application behind the Web ACL. Roll out to a non-production ACL first.",
        "",
        "## Implementation plan",
        "1. Change rollout.json with `wafctl " + ("promote" if action == "promote" else "rollback") + f" ... --change {change_id}` and open a PR.",
        "2. `tofu plan` shows only the override_action or action change for this one rule. Reviewer confirms.",
        "3. Apply to the non-production ACL, wait one traffic cycle, run the validation steps.",
        "4. Apply to production inside the approved window.",
        "",
        "## Validation (first 30 minutes, then daily for a week)",
        f"- Rule block count matches the would-block estimate. Queries: {QUERY_HINT}.",
        "- Origin 4xx and 5xx rate unchanged against the previous week, same hour.",
        "- No new support tickets or app-team reports mentioning 403s.",
        "- Sampled requests for this rule show attacks, not customer paths.",
        "",
        "## Rollback plan",
        f"- Trigger: customer-facing 403s traced to {rule}, or origin error rate up more than 2x baseline.",
        f"- Action: `wafctl rollback rollout.json {rule} --change <new id>`, merge, apply. The rule returns to count.",
        "- Time to restore: one plan and apply, under 10 minutes. No data migration, nothing to undo.",
        "- Emergency path: set the rule to count in the console first to stop the damage, then reconcile git within the day.",
        "",
        "## Who to tell",
        "- Change advisory board, application owners behind the ACL, security operations, on-call.",
    ]
    if emergency:
        lines += [
            "",
            "## Emergency change",
            "- Approval: verbal from the on-call security lead, written retroactively within one business day.",
            "- Scope is one rule or one IP block. Anything larger goes through the standard path.",
        ]
    return "\n".join(lines) + "\n"
