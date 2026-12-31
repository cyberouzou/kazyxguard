"""Run: python examples/check_policy.py"""

from pathlib import Path

from kazyxguard import load_policy

policy_path = Path(__file__).with_name("policy.example.json")
engine = load_policy(policy_path)

requests = [
    ("agent:research", "file:read", "docs/public.txt"),
    ("agent:research", "file:read", "secrets/credentials.txt"),
    ("agent:research", "file:write", "docs/public.txt"),
]

for subject, action, resource in requests:
    decision = engine.evaluate(subject, action, resource)
    outcome = "ALLOW" if decision.allowed else "DENY"
    print(f"{outcome:5} {subject} -> {action} -> {resource} [{decision.reason_code}]")
