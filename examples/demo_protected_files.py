"""Demonstrate allow, explicit deny, default deny, and audit events."""

from kazyxguard.file_guard import ProtectedFileService
from kazyxguard.policy_io import load_policy

from pathlib import Path


ROOT = Path(__file__).parent
events: list[dict[str, str | bool]] = []
service = ProtectedFileService(
    ROOT / "demo_files",
    load_policy(ROOT / "policy.example.json"),
    audit_sink=events.append,
)

requests = [
    ("agent:research", "docs/public.txt"),
    ("agent:research", "secrets/credentials.txt"),
    ("agent:research", "docs/not-listed.txt"),
]

for subject, resource in requests:
    print(f"\\nREQUEST subject={subject} resource={resource}")
    try:
        print("RESULT ALLOW")
        print(service.read_text(subject, resource), end="")
    except (PermissionError, ValueError) as exc:
        print(f"RESULT DENY ({exc})")

print("\\nAUDIT EVENTS (no file contents):")
for event in events:
    print(event)
