# HTTP API Contract — Prototype v0.2

**Status:** local experimental demo; not production-ready.

## Base URL

The example server binds to `http://127.0.0.1:8000` only.

## Authentication and identity

Protected file endpoints require:

```http
Authorization: Bearer <configured-token>
```

The application receives a trusted mapping from token to subject at construction time. The caller cannot set or override the subject in the URL or request body. Configured tokens must be ASCII strings of at least 32 characters. Generate them with a cryptographically secure random generator and keep them out of source control and logs.

The example is not an identity provider and has no token rotation/revocation, TLS termination, rate limiting, or external identity integration. Do not expose it directly to an untrusted network.

## Endpoints

### `GET /health`

Returns process health without requiring a token.

```json
{"status":"ok"}
```

### `GET /v1/files/{resource_path}`

Reads a UTF-8 text file under the configured root only if the policy engine authorizes `file:read` for the token-mapped subject and exact slash-separated resource path.

Controls include strict relative-path validation, descriptor-relative POSIX file opening with no-follow flags, regular-file enforcement, and a 1 MiB default read limit. Symlink components are rejected.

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
| `400 Bad Request` | Invalid, unavailable, unsafe, or oversized resource |
| `401 Unauthorized` | Missing or invalid bearer token |
| `403 Forbidden` | The identity is not authorized by policy |
| `200 OK` | Policy allowed the read and UTF-8 content was returned |

A denied request returns a generic `{"detail":"Access denied"}` response. The PEP evaluates policy before opening the target, reducing resource-existence disclosure for denied resources.

## Response headers

The API adds `Cache-Control: no-store`, `Pragma: no-cache`, `X-Content-Type-Options: nosniff`, and `Referrer-Policy: no-referrer`.

## Audit

The PEP emits minimal decision events if an audit sink is configured. The example runner writes JSON records to standard output. File contents and bearer tokens are not included. Output is not durable or tamper-evident. A deployment that requires auditable access must configure and test a reliable sink.

## Operational limitations

- Loopback binding is a demo deployment choice, not a production transport security strategy.
- No TLS termination, rate limiting, token rotation/revocation, external identity provider, or durable audit backend.
- The PEP protects only operations that pass through it.
- Root directory and parent directories must be administrator-controlled.
- This API is a vertical-slice prototype, not a production Zero Trust gateway.
