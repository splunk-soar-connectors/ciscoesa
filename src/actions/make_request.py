# Copyright (c) 2017-2026 Splunk Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""The make request action: call any AsyncOS REST API endpoint with the asset's login."""

import json
import math
import re
from typing import Any
from urllib.parse import parse_qsl

from soar_sdk.abstract import SOARClient
from soar_sdk.action_results import MakeRequestOutput
from soar_sdk.exceptions import ActionFailure
from soar_sdk.params import MakeRequestParams, Param

from ..asset import Asset
from ..consts import MAKE_REQUEST_BLOCKED_HEADERS, REQUEST_TIMEOUT
from ..esa_client import send_request
from ..results import action_result

# Anything like "https://", "HTTP://" or "ftp://" at the start is a full URL
_URL_SCHEME = re.compile(r"^[a-z][a-z0-9+.-]*://", re.IGNORECASE)


def _has_control_characters(text: str) -> bool:
    # Tabs, line breaks and other control characters would break the request
    # line or a header, so httpx2 refuses them with an unhandled error
    return any(ord(char) < 32 or ord(char) == 127 for char in text)


def _loads(text: str) -> Any:
    """Parse JSON text, refusing NaN and Infinity.

    Python's json accepts them, but they are not valid JSON, so httpx2 can't
    send them and fails with an unhandled error.
    """

    def _reject(constant: str) -> None:
        raise ValueError(f"{constant} is not valid JSON")

    return json.loads(text, parse_constant=_reject)


def _check_scalar(value: Any, what: str) -> None:
    # Nested objects and null have no single text form in a URL or header, and
    # NaN and Infinity are not valid JSON numbers
    if (
        value is None
        or isinstance(value, dict | list)
        or (isinstance(value, float) and not math.isfinite(value))
    ):
        raise ActionFailure(
            f"Invalid {what}: values must be strings, numbers or true/false"
        )


class EsaMakeRequestParams(MakeRequestParams):
    endpoint: str = Param(
        description=(
            "AsyncOS REST API path, added to the asset's URL. Examples: "
            "'/esa/api/v2.0/health', "
            "'/esa/api/v2.0/config/dictionaries?device_type=esa'."
        ),
        required=True,
    )
    verify_ssl: bool = Param(
        description=(
            "Not used: the asset's 'Verify server certificate' setting "
            "decides whether the certificate is checked."
        ),
        required=False,
        default=True,
    )


def _get_endpoint(endpoint: str) -> str:
    # Only paths on the asset's ESA are allowed, so the login is never
    # sent to another host. Reject full URLs in any case ("HTTPS://..."),
    # scheme-relative "//host" paths, "#fragments", which would be dropped, and
    # control characters.
    endpoint = endpoint.strip()
    if (
        not endpoint
        or _URL_SCHEME.match(endpoint)
        or endpoint.startswith("//")
        or "#" in endpoint
        or _has_control_characters(endpoint)
    ):
        raise ActionFailure(
            f"Invalid endpoint: '{endpoint}'. Give a path such as "
            "'/esa/api/v2.0/health', without the URL; it is added to the asset's URL."
        )
    return endpoint if endpoint.startswith("/") else f"/{endpoint}"


def _get_headers(params: EsaMakeRequestParams) -> dict[str, str]:
    headers = {"Accept": "application/json", "Content-Type": "application/json"}
    if not params.headers:
        return headers

    try:
        parsed = _loads(params.headers)
    except (ValueError, TypeError) as e:
        raise ActionFailure(f"Invalid JSON headers: {params.headers}") from e
    if not isinstance(parsed, dict):
        raise ActionFailure(f"Invalid JSON headers: {params.headers}")

    user_headers = {}
    for name, value in parsed.items():
        _check_scalar(value, "JSON headers")
        # A JSON true is sent as "true", not Python's "True"
        text = value if isinstance(value, str) else json.dumps(value)
        if _has_control_characters(name) or _has_control_characters(text):
            raise ActionFailure(
                "Invalid JSON headers: control characters are not allowed"
            )
        # HTTP headers are ASCII; httpx2 fails with an unhandled error otherwise
        if not name.isascii() or not text.isascii():
            raise ActionFailure(
                "Invalid JSON headers: only ASCII characters are allowed"
            )
        user_headers[name] = text
    user_names = {name.lower() for name in user_headers}
    blocked = sorted(user_names & MAKE_REQUEST_BLOCKED_HEADERS)
    if blocked:
        raise ActionFailure(
            f"Headers {', '.join(blocked)} can't be set: the asset supplies the "
            "login and the host"
        )

    # Header names are case-insensitive: a user "accept" replaces the default
    headers = {
        name: value for name, value in headers.items() if name.lower() not in user_names
    }
    headers.update(user_headers)
    return headers


def _get_query_params(
    params: EsaMakeRequestParams, endpoint: str
) -> tuple[str, list[tuple[str, Any]] | None]:
    """Return (endpoint, params) for the request.

    A JSON object is sent as query parameters. httpx2 replaces any query already
    in the endpoint when params are given, so the endpoint's query is moved into
    the params too, and a key in the JSON object wins over the same key there.
    """
    if not params.query_parameters:
        return endpoint, None

    # Accept a JSON object, or a plain query string such as ?a=1&b=2
    try:
        parsed = json.loads(params.query_parameters)
    except (json.JSONDecodeError, TypeError):
        query_string = params.query_parameters.strip().lstrip("?")
        if "#" in query_string or _has_control_characters(query_string):
            raise ActionFailure(
                f"Invalid query parameters: {params.query_parameters}"
            ) from None
        separator = "&" if "?" in endpoint else "?"
        return f"{endpoint}{separator}{query_string}", None

    if not isinstance(parsed, dict):
        raise ActionFailure(f"Invalid query parameters: {params.query_parameters}")

    path, _, endpoint_query = endpoint.partition("?")
    merged = [
        (name, value)
        for name, value in parse_qsl(endpoint_query, keep_blank_values=True)
        if name not in parsed
    ]
    for name, value in parsed.items():
        # {"a": [1, 2]} becomes ?a=1&a=2, as httpx2 does for a dict
        values = value if isinstance(value, list) else [value]
        for item in values:
            _check_scalar(item, "query parameters")
        merged.extend((str(name), item) for item in values)
    return path, merged


def _get_body(
    params: EsaMakeRequestParams, headers: dict[str, str]
) -> tuple[Any, str | None]:
    """Return (json_body, content): a parsed JSON body, or the raw text body."""
    if not params.body:
        return None, None

    content_type = next(
        (value for name, value in headers.items() if name.lower() == "content-type"),
        "",
    )
    if "json" not in content_type.lower():
        return None, params.body

    try:
        parsed = _loads(params.body)
    except (ValueError, TypeError) as e:
        raise ActionFailure(f"Invalid JSON body: {params.body}") from e

    # httpx2 sends no body at all for json=None, so send an explicit null as text
    if parsed is None:
        return None, "null"
    return parsed, None


def make_request(
    params: EsaMakeRequestParams, soar: SOARClient, asset: Asset
) -> MakeRequestOutput:
    """Send the request and return its status code and body."""
    endpoint = _get_endpoint(params.endpoint)
    headers = _get_headers(params)
    endpoint, query_params = _get_query_params(params, endpoint)
    json_body, content = _get_body(params, headers)
    if params.timeout is not None and params.timeout <= 0:
        raise ActionFailure("timeout must be greater than zero")

    # HTTP error statuses are returned, not raised, so the caller can inspect them
    response = send_request(
        asset,
        params.http_method,
        endpoint,
        params=query_params,
        json_body=json_body,
        content=content,
        headers=headers,
        timeout=params.timeout or REQUEST_TIMEOUT,
    )
    return MakeRequestOutput(
        status_code=response.status_code, response_body=response.text
    )


def make_request_action(params: EsaMakeRequestParams, soar: SOARClient, asset: Asset):
    """
    Call an AsyncOS REST API endpoint with the asset's login. The action completes for any HTTP status; check the status code in the summary or the status_code output.
    """
    # The action succeeds whatever the HTTP status (a 404 is still a completed
    # request), so show the status code in the summary and message too.
    # SDK 8.0.2's make_request decorator ignores soar.set_summary(), so build the
    # ActionResult here (as the IPinfo and Confluence apps do). No return annotation on
    # purpose: the decorator reads the output schema from
    # output_class=MakeRequestOutput instead (see register_actions).
    try:
        output = make_request(params, soar, asset)
    except ActionFailure as e:
        # Keep the parameters on a failed run too, as the other actions do
        return action_result(params, status=False, message=e.message)

    return action_result(
        params,
        status=True,
        message=f"Status code: {output.status_code}",
        data=[output.model_dump(by_alias=True)],
        summary={"status_code": output.status_code},
    )
