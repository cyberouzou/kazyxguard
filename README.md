# KazyxGuard

**An Open-Source Zero Trust Security Platform for AI Systems, Infrastructure, and Privacy-Preserving Computing**

KazyxGuard is an experimental, modular cybersecurity project that turns a small set of Zero Trust principles into testable enforcement controls. The current implementation is a Python policy engine with protected-file and controlled-tool enforcement points, plus a local authenticated FastAPI adapter.

> **Status: research prototype.** It is not a production security gateway, OS sandbox, endpoint protection system, or complete MCP security product. See [Security](docs/SECURITY.md) and the [threat model](docs/THREAT_MODEL.md).

## What is implemented

- **Policy decision point (Core):** exact subject/action/resource matching, explicit deny, default-deny, deterministic reason codes.
- **Strict policy input:** schema validation, malformed-document rejection, duplicate JSON-key rejection, and an input-size limit.
- **Protected-file PEP:** read-only access under a configured root; strict relative-path validation; descriptor-relative POSIX opens with no-follow flags; symlink and non-regular-file rejection; bounded reads (1 MiB by default); mandatory pre-operation audit sink.
- **Local HTTP API:** bearer tokens mapped to server-side identities, minimum 32-character ASCII token configuration, constant-time token comparison, and no-cache/security response headers. The demo binds to loopback.
- **Controlled tool PEP:** only explicitly registered Python handlers can run; tool names and arguments are validated; policy authorization and a mandatory pre-execution audit happen before the handler.
- **Verification:** unit/integration tests, runnable demonstrations, GitHub Actions, and Ruff.

## Architecture

```text
Trusted caller / local API
        |
        v
Identity mapping (API tokens -> server-side subject)
        |
        v
Policy Enforcement Point (file or registered tool)
        |                       |
        v                       v
Core Policy Decision Point   Audit sink
        |
        v
Allow only on explicit policy match; otherwise deny
```

The AI model does not authorize itself. An agent may propose an action, but the trusted enforcement point independently evaluates policy before a protected operation. Retrieved documents, prompts, model output, and tool results are treated as untrusted data.

See [Architecture](docs/ARCHITECTURE.md), [API contract](docs/API_CONTRACT.md), [Threat model](docs/THREAT_MODEL.md), [Security policy](docs/SECURITY.md), and [Roadmap](docs/ROADMAP.md).

## Quick start

Python 3.11+ on a supported POSIX system is required for the hardened file-access implementation.

```bash
git clone https://github.com/cyberouzou/kazyxguard.git
cd kazyxguard
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
python -m pytest -v
python -m ruff check .
python examples/demo_protected_files.py
python examples/demo_controlled_tools.py
```

The file demo uses synthetic fixtures only. A passing test suite proves only the covered behaviours; it is not proof of complete security.

## Run the local API

In terminal 1, generate a random demo token and start the API:

```bash
export KAZYXGUARD_API_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
printf 'Copy this token into terminal 2: %s\n' "$KAZYXGUARD_API_TOKEN"
python examples/run_api.py
```

In terminal 2, activate the same virtual environment and set the copied token:

```bash
export KAZYXGUARD_API_TOKEN='PASTE_TOKEN_FROM_TERMINAL_1'
curl -i http://127.0.0.1:8000/health
curl -i -H "Authorization: Bearer $KAZYXGUARD_API_TOKEN" \
  http://127.0.0.1:8000/v1/files/docs/public.txt
curl -i http://127.0.0.1:8000/openapi.json
```

Expected results: `/health` and `/openapi.json` return HTTP 200; an authorized file read returns HTTP 200; an invalid token returns HTTP 401; a valid identity requesting a denied file returns HTTP 403. The token is mapped server-side to the fixed demo identity `agent:research`; clients cannot choose the subject.

The API is bound to `127.0.0.1` by design. Do not expose it directly to an untrusted network.

## Project goals — not yet implemented

- **AI Shield:** real MCP transport integration, agent/RAG security controls, and isolated prompt-injection regression scenarios.
- **Sentinel:** reproducible attack simulations, telemetry, and measured prevention/detection results.
- **Crypto:** standards-aligned post-quantum and cryptographic-agility experiments.
- **Privacy-preserving computing:** separate homomorphic-encryption experiments with performance and accuracy measurements.

These are future milestones, not claims about current capabilities. They must be implemented and tested behind explicit trust boundaries before being described as protections.

## Design principles

- Default deny and least privilege.
- Server-side identity and policy enforcement.
- Separation between model-generated proposals and trusted authorization.
- Fail closed when authorization or required pre-operation audit fails.
- Minimal audit records; never log tokens, secrets, prompts, or protected file contents.
- Reproducible tests, documented limitations, and honest security claims.

## License

MIT. See [LICENSE](LICENSE).
