"""Run the local API demo on loopback only.

Set KAZYXGUARD_API_TOKEN to a long, random demo token before launching.
This example maps that token to the fixed demo identity agent:research.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import uvicorn

from kazyxguard.api import create_app
from kazyxguard.file_guard import ProtectedFileService
from kazyxguard.policy_io import load_policy

ROOT = Path(__file__).parent
token = os.environ.get("KAZYXGUARD_API_TOKEN", "")
if len(token) < 32:
    raise SystemExit("Set KAZYXGUARD_API_TOKEN to a random value of at least 32 characters.")

def write_audit_event(event: dict[str, str | bool]) -> None:
    """Write one minimal JSON audit event without file contents."""
    print(json.dumps(event, sort_keys=True), flush=True)


service = ProtectedFileService(
    ROOT / "demo_files",
    load_policy(ROOT / "policy.example.json"),
    audit_sink=write_audit_event,
)
app = create_app(service, {token: "agent:research"})

if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8000)
