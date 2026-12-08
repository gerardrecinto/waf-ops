import argparse
import json
import sys

from . import analyze, change, gate, logs, rollout, sample


def _records(args):
    return list(logs.read_logs(args.logs))


def _thresholds(args):
    return gate.Thresholds(min_days=args.min_days, min_requests=args.min_requests,
                           max_unique_ips=args.max_unique_ips, max_block_rate=args.max_block_rate)


def cmd_sample(args):
    sample.write(args.out, seed=args.seed)
    print(f"wrote {args.out} (synthetic)")
    return 0


def cmd_summary(args):
    s = analyze.summary(_records(args))
    if args.json:
        print(json.dumps(s, indent=2))
        return 0
    print(f"{s['total']} requests over {s['days']} days, accounts: {', '.join(f'{a}={n}' for a, n in sorted(s['accounts'].items()))}")
    print("actions: " + ", ".join(f"{a}={n}" for a, n in sorted(s["actions"].items())))
    for title, key in (("blocking rules", "blocking_rules"), ("blocked IPs", "blocked_ips"), ("blocked URIs", "blocked_uris")):
        print(f"{title}:")
        for name, n in s[key]:
            print(f"  {n:>6}  {name}")
    print("label families: " + ", ".join(f"{k}={v}" for k, v in sorted(s["label_families"].items())))
    return 0


def cmd_count_report(args):
    rep = analyze.count_report(_records(args))
    if args.json:
        print(json.dumps(rep, indent=2))
        return 0
    print(f"{rep['total']} requests, {rep['days']:.1f} days, {rep['unique_ips']} clients")
    print(f"{'rule':<75} {'matches':>7} {'would-block':>11} {'clients':>7}  top uri")
    for key, s in sorted(rep["rules"].items(), key=lambda kv: -kv[1]["matches"]):
        print(f"{key:<75} {s['matches']:>7} {s['would_block']:>11} {s['unique_ips']:>7}  {s['top_uri']} ({s['top_uri_share']:.0%})")
    return 0


def _gate(args, group):
    report = analyze.count_report(_records(args))
    return gate.evaluate_group(group, report, _thresholds(args))


def cmd_gate(args):
    results = _gate(args, args.rule)
    for r in results:
        print(f"{'PASS' if r['ok'] else 'FAIL'}  {r['rule']}: {'; '.join(r['reasons'])}")
    return 0 if all(r["ok"] for r in results) else 1


def cmd_promote(args):
    data = rollout.load(args.rollout)
    entry = rollout.find(data, args.rule)
    if entry["mode"] != "count":
        print(f"{args.rule} is already {entry['mode']}")
        return 1
    results = _gate(args, args.rule)
    keep = set(args.keep_count or [])
    failing = [r["rule"] for r in results if not r["ok"] and r["rule"].split("/", 1)[-1] not in keep]
    for r in results:
        print(f"{'PASS' if r['ok'] else 'FAIL'}  {r['rule']}: {'; '.join(r['reasons'])}")
    if failing:
        print("not promoted. Fix with a scope-down, or pass --keep-count <inner rule> to leave that rule in count.")
        return 1
    rollout.promote(data, args.rule, args.change, keep_count=sorted(keep))
    if not args.dry_run:
        rollout.save(args.rollout, data)
    print(f"{args.rule}: count to block ({'dry run' if args.dry_run else 'rollout.json updated'}), change {args.change}")
    return 0


def cmd_rollback(args):
    data = rollout.load(args.rollout)
    rollout.rollback(data, args.rule, args.change)
    rollout.save(args.rollout, data)
    print(f"{args.rule}: block to count, change {args.change}")
    return 0


def cmd_change(args):
    gate_results = _gate(args, args.rule) if args.logs else None
    text = change.render(args.rule, args.action, args.change, kind=args.kind,
                         gate_results=gate_results, keep_count=args.keep_count or ())
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(text)
        print(f"wrote {args.out}")
    else:
        print(text, end="")
    return 0


def cmd_lint(args):
    errors, warnings = rollout.lint(rollout.load(args.rollout), max_count_days=args.max_count_days)
    for w in warnings:
        print(f"warn   {w}")
    for e in errors:
        print(f"error  {e}")
    return 1 if errors or (args.strict and warnings) else 0


def _add_thresholds(p):
    p.add_argument("--min-days", type=float, default=7.0)
    p.add_argument("--min-requests", type=int, default=1000)
    p.add_argument("--max-unique-ips", type=int, default=10)
    p.add_argument("--max-block-rate", type=float, default=0.05)


def main(argv=None):
    p = argparse.ArgumentParser(prog="wafctl", description="AWS WAF log analysis and count to block gating")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("sample", help="write synthetic WAF logs")
    s.add_argument("out")
    s.add_argument("--seed", type=int, default=7)
    s.set_defaults(fn=cmd_sample)

    for name, fn, helptext in (("summary", cmd_summary, "traffic summary"), ("count-report", cmd_count_report, "count-mode matches per rule")):
        s = sub.add_parser(name, help=helptext)
        s.add_argument("logs", nargs="+", help="JSON-lines files, .gz ok, - for stdin")
        s.add_argument("--json", action="store_true")
        s.set_defaults(fn=fn)

    s = sub.add_parser("gate", help="is this rule safe to move from count to block")
    s.add_argument("rule", help="managed group or custom rule name")
    s.add_argument("logs", nargs="+")
    _add_thresholds(s)
    s.set_defaults(fn=cmd_gate)

    s = sub.add_parser("promote", help="gate, then flip count to block in rollout.json")
    s.add_argument("rollout")
    s.add_argument("rule")
    s.add_argument("logs", nargs="+")
    s.add_argument("--change", required=True, help="change record id")
    s.add_argument("--keep-count", nargs="*", help="inner rules that stay in count")
    s.add_argument("--dry-run", action="store_true")
    _add_thresholds(s)
    s.set_defaults(fn=cmd_promote)

    s = sub.add_parser("rollback", help="flip block back to count")
    s.add_argument("rollout")
    s.add_argument("rule")
    s.add_argument("--change", required=True)
    s.set_defaults(fn=cmd_rollback)

    s = sub.add_parser("change", help="write a change record for a promotion or rollback")
    s.add_argument("rule")
    s.add_argument("--action", choices=("promote", "rollback"), default="promote")
    s.add_argument("--change", required=True)
    s.add_argument("--kind", choices=("standard", "emergency"), default="standard")
    s.add_argument("--logs", nargs="*", help="attach gate evidence from these logs")
    s.add_argument("--keep-count", nargs="*")
    s.add_argument("--out")
    _add_thresholds(s)
    s.set_defaults(fn=cmd_change)

    s = sub.add_parser("lint", help="check rollout.json")
    s.add_argument("rollout")
    s.add_argument("--strict", action="store_true", help="warnings fail too")
    s.add_argument("--max-count-days", type=int, default=30)
    s.set_defaults(fn=cmd_lint)

    args = p.parse_args(argv)
    try:
        return args.fn(args)
    except (KeyError, ValueError, FileNotFoundError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
