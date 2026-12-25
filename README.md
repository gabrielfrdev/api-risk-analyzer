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

## On a larger API

[crAPI](https://github.com/OWASP/crAPI) is an API that OWASP makes vulnerable on purpose. This runs the tool on its OpenAPI file, fixed to one commit so the result stays the same:

```bash
curl -L -o crapi.json https://raw.githubusercontent.com/OWASP/crAPI/4f7d4cb8cb65c94a471f1c55af6a134a15e81564/openapi-spec/crapi-openapi-spec.json
api-risk-analyzer --input crapi.json
```

```
loaded endpoints: 44
findings: 13 (critical: 10, high: 1, medium: 2)
```

It takes under a second. Nine alerts are paths with an object id and no declared ownership check, one is an admin route with no declared role, and one is a login with no declared rate limit. The other two are login responses that include a `token` field, which is expected for a login but worth confirming. All of them are places to review, not confirmed flaws: the tool only reads the API description, so someone still has to look at the code.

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
- Object ids are only found in the path. An id in the query string, like `?report_id=1`, is missed.
- Only local `$ref` values (`#/components/...`) are followed. A `$ref` to another file or URL is not loaded, so sensitive fields behind it are missed.

## Tests

```bash
python -m unittest discover -s tests
```

## License

MIT, see [LICENSE](LICENSE).
