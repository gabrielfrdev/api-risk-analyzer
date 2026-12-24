# api-risk-analyzer

![tests](https://github.com/gabrielfrdev/api-risk-analyzer/actions/workflows/ci.yml/badge.svg)

A Python command-line tool that reads an OpenAPI file and points out routes with missing security controls: no authentication, no check on who owns the object, unsigned webhooks. It uses only the standard library.

It works like a linter for the API description. It never calls the API, so it can tell you that a route does not declare authentication, but not that your authentication code has a bug.

## Try it

```bash
git clone https://github.com/gabrielfrdev/api-risk-analyzer.git
cd api-risk-analyzer
pip install .
api-risk-analyzer --input examples/openapi_sample.json --fail-on high
```

```
loaded endpoints: 5
findings: 1 (high: 1)
report saved: reports/generated-report.json
Failed: found high severity issue (limit was high)
```

The sample has a webhook that does not check signatures.

## Rules

| Rule | Severity | Reports |
|---|---|---|
| `AUTH-001` | high | a route that never says whether it needs authentication |
| `AUTH-002` | high | a login route with no rate limit |
| `API1-001` | critical | a path with an object id, like `/users/{id}`, and no ownership check |
| `API5-001` | critical | an `/admin` route with no required role |
| `WEBHOOK-001` | high | a webhook with no signature check |
| `DATA-001` | medium | a response with a field like `password`, `token`, or `cpf` |

A route with `security: []` is public on purpose, so `AUTH-001` skips it.

## Options

| | |
|---|---|
| `--input` | OpenAPI file in JSON, or a plain list of routes like [this one](examples/sample_api.json) |
| `--format` | `json` (default), `markdown`, or `sarif` for GitHub code scanning |
| `--output` | where to save the report, `reports/generated-report.*` by default |
| `--fail-on` | exit with an error from this severity up: `low`, `medium`, `high`, `critical` |

## Telling it about your controls

OpenAPI has a standard field for authentication but not for the other controls. Declare them on the path or on the operation:

```json
"/users/{id}": {
  "x-object-authorization": true,
  "get": { "x-rate-limit": true, "x-role-required": "admin" }
}
```

Webhooks use `x-signature-required`, and `x-response-sensitive-fields` takes a list of extra fields to check.

## Limits

- JSON only. Convert YAML files first.
- `$ref` is not followed, so sensitive fields inside shared schemas are missed.

## Tests

```bash
python -m unittest discover -s tests
```

## License

MIT, see [LICENSE](LICENSE).
