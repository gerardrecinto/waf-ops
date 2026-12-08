.PHONY: test demo tf
test:
	python3 -m pytest -q tests

demo:
	python3 -m wafctl sample /tmp/waf.jsonl
	python3 -m wafctl count-report /tmp/waf.jsonl
	python3 -m wafctl gate AWSManagedRulesCommonRuleSet /tmp/waf.jsonl || true

tf:
	for m in web-acl firewall-manager security-services; do (cd modules/$$m && tofu init -backend=false && tofu validate && tofu test) || exit 1; done
