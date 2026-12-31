# HTTP API Contract — Prototype v0.1

Status: implemented on `docs/initial-roadmap`; experimental local demo, not production-ready.

## Base URL

The example server binds to `http://127.0.0.1:8000` only.

## Authentication and identity

Protected endpoints require an HTTP bearer token:

```http
Authorization: Bearer <configured-token>
```

The application receives a trusted mapping from token to subject at construction time. The caller cannot set or override the subject in the URL or request body. The demonstration runner maps its configured token to `agent:research`.

Tokens must be ASCII strings; the demo runner requires at least 32 characters. Generate a random token and keep it out of source control and logs. The example is not an identity provider and has no rotation, revocation, or TLS configuration.

## Endpoints

### `GET /health`

Returns process health without requiring a token.

Example response:

```json
{"status": "ok"}
```

### `GET /v1/files/{resource_path}`

Reads a UTF-8 text file under the configured protected root, only if the policy engine authorizes `file:read` for the token-mapped subject and canonical resource.

Success (`200 OK`):

```json
{
  "resource": "docs/public.txt",
  "content": "Document public de démonstration : aucun secret ici.\n"
}
```

## Error contract

| HTTP status | Meaning |
|---|---|
| `400 Bad Request` | Invalid, unavailable, or non-readable resource path |
| `401 Unauthorized` | Missing or invalid bearer token |
| `403 Forbidden` | The identity is not authorized by policy |
| `200 OK` | Policy allowed the read and UTF-8 content was returned |

A denied request returns a generic `{"detail":"Access denied"}` response. The PEP evaluates the policy before checking whether a denied target exists, reducing resource-existence disclosure.

## Audit

The PEP emits a minimal decision event to the configured audit sink. The example runner prints JSON records to standard output. File contents and bearer tokens are not included. Output is not yet durable or tamper-evident.

## Operational limitations

- Do not expose the demo API to a network.
- No TLS, rate limiting, token rotation/revocation, external identity provider, or durable audit backend.
- The PEP protects only operations that pass through it.
- Filesystem path resolution followed by file opening has a residual TOCTOU race.
- This API is a vertical-slice prototype, not a production Zero Trust gateway.
