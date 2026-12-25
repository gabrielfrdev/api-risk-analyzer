from api_risk_analyzer.rules import is_sensitive_field_name

HTTP_METHODS = {"get", "post", "put", "delete", "patch", "options", "head"}


def _extension_value(path_details, operation_details, name, default=None):
    if name in operation_details:
        return operation_details[name]
    if name in path_details:
        return path_details[name]
    return default


def _boolean_extension(path_details, operation_details, name, default=False):
    value = _extension_value(path_details, operation_details, name, default)
    if not isinstance(value, bool):
        raise ValueError(f"{name} must be a boolean")
    return value


def _string_extension(path_details, operation_details, name):
    value = _extension_value(path_details, operation_details, name)
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a string")
    value = value.strip()
    return value or None


def _string_list_extension(path_details, operation_details, name):
    value = _extension_value(path_details, operation_details, name, [])
    if not isinstance(value, list):
        raise ValueError(f"{name} must be a list")
    if not all(isinstance(item, str) for item in value):
        raise ValueError(f"{name} must contain strings")
    return [item.strip() for item in value if item.strip()]


def _requires_auth(security):
    if security is None:
        return False
    if not isinstance(security, list):
        raise ValueError("OpenAPI 'security' must be a list")
    if not security:
        return False
    return all(bool(requirement) for requirement in security)


def _resolve_local_ref(ref, root, seen):
    if not isinstance(ref, str) or not ref.startswith("#/") or root is None:
        return None
    if ref in seen:
        return None
    node = root
    for part in ref[2:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        if not isinstance(node, dict) or part not in node:
            return None
        node = node[part]
    return node


def _infer_response_fields(operation_details, root=None):
    fields = set()

    def _traverse(node, seen):
        if isinstance(node, dict):
            ref = node.get("$ref")
            if isinstance(ref, str):
                target = _resolve_local_ref(ref, root, seen)
                if target is not None:
                    _traverse(target, seen | {ref})
                return
            for k, v in node.items():
                if k == "properties" and isinstance(v, dict):
                    for prop_name in v.keys():
                        if is_sensitive_field_name(prop_name):
                            fields.add(str(prop_name))
                _traverse(v, seen)
        elif isinstance(node, list):
            for item in node:
                _traverse(item, seen)

    _traverse(operation_details.get("responses", {}), frozenset())
    return list(fields)


def parse_openapi(data):
    endpoints = []

    global_security = data.get("security")
    _requires_auth(global_security)

    paths = data.get("paths", {})
    if not isinstance(paths, dict):
        raise ValueError("OpenAPI 'paths' must be an object")

    for route, path_details in paths.items():
        if not isinstance(path_details, dict):
            raise ValueError(f"OpenAPI path '{route}' must be an object")

        for method, operation_details in path_details.items():
            if method.lower() not in HTTP_METHODS or not isinstance(operation_details, dict):
                continue

            security = operation_details.get("security")
            if security is None:
                security = global_security
            auth_required = _requires_auth(security)

            endpoint = {
                "method": method.upper(),
                "path": route,
                "auth_required": auth_required,
                # "security: []" makes a route public on purpose. No "security" at all means nobody decided.
                "public": security is not None and not auth_required,
                "object_authorization": _boolean_extension(
                    path_details,
                    operation_details,
                    "x-object-authorization",
                ),
                "role_required": _string_extension(
                    path_details,
                    operation_details,
                    "x-role-required",
                ),
                "rate_limit": _boolean_extension(
                    path_details,
                    operation_details,
                    "x-rate-limit",
                ),
                "signature_required": _boolean_extension(
                    path_details,
                    operation_details,
                    "x-signature-required",
                ),
            }

            explicit_fields = _string_list_extension(
                path_details,
                operation_details,
                "x-response-sensitive-fields",
            )
            inferred_fields = _infer_response_fields(operation_details, root=data)
            endpoint["response_sensitive_fields"] = sorted(
                set(explicit_fields + inferred_fields)
            )

            endpoints.append(endpoint)

    return endpoints
