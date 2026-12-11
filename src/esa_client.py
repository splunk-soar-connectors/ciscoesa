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
"""Calls to the AsyncOS REST API, with the same rules and messages as legacy."""

from typing import Any

import httpx2
from soar_sdk.exceptions import ActionFailure
from soar_sdk.logging import getLogger

from .asset import Asset
from .consts import (
    ERROR_FROM_SERVER,
    ERROR_JSON_PARSE,
    ERROR_OTHER_MESSAGE,
    ERROR_RESPONSE_MESSAGES,
    ERROR_SERVER_CONNECTIVITY,
    REQUEST_TIMEOUT,
    REST_RESP_SUCCESS,
    UNEXPECTED_RESPONSE,
)

logger = getLogger()


class EsaHTTPError(ActionFailure):
    """An error reply from the ESA. Keeps the status code and the AsyncOS error text."""

    def __init__(
        self, message: str, status_code: int, asyncos_message: str | None = None
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.asyncos_message = asyncos_message


def build_url(asset: Asset, endpoint: str) -> str:
    # Same as legacy: the asset URL without slashes at either end, then the endpoint
    return f"{asset.url.strip('/')}{endpoint}"


def send_request(
    asset: Asset,
    method: str,
    endpoint: str,
    *,
    params: Any = None,
    json_body: Any = None,
    content: str | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = REQUEST_TIMEOUT,
) -> httpx2.Response:
    """Send one request to the AsyncOS REST API and return the raw reply.

    This is the only place that adds the credentials (HTTP basic auth with the
    asset's username and password, as legacy sent them), so every action
    authenticates the same way. Connection errors become ActionFailure; HTTP error
    statuses are returned.
    """
    options: dict[str, Any] = {}
    # Only pass a text body when there is one, so httpx2 can send json_body
    if content is not None:
        options["content"] = content

    try:
        return httpx2.request(
            method.upper(),
            build_url(asset, endpoint),
            auth=(asset.username, asset.password),
            headers=headers or {"Accept": "application/json"},
            params=params,
            json=json_body,
            timeout=timeout,
            # Legacy (requests) followed redirects, and only sent GET. A redirect
            # turns POST or DELETE into a GET that would look like success, so other
            # methods return the redirect status instead. httpx2 drops the login on
            # a redirect to another host, as requests does
            follow_redirects=method.upper() == "GET",
            verify=asset.verify_server_cert is not False,
            **options,
        )
    except httpx2.HTTPError as e:
        raise ActionFailure(f"{ERROR_SERVER_CONNECTIVITY}. {e}") from e
    except httpx2.InvalidURL as e:
        # Not an HTTPError: a URL httpx2 can't build, e.g. a bad asset URL
        raise ActionFailure(f"{ERROR_SERVER_CONNECTIVITY}. Invalid URL: {e}") from e


def get_asyncos_message(response_data: Any) -> str | None:
    """The error text of an AsyncOS JSON error body: {"error": {"message": ...}} or {"error": "..."}."""
    if not isinstance(response_data, dict):
        return None
    error = response_data.get("error")
    if isinstance(error, dict):
        return error.get("message") or None
    if isinstance(error, str) and error:
        return error
    return None


def rest_call(
    asset: Asset,
    endpoint: str,
    *,
    method: str = "GET",
    params: dict[str, Any] | None = None,
    json_body: Any = None,
    success_codes: tuple[int, ...] | None = None,
) -> dict:
    """Call the AsyncOS REST API and return the JSON object it sent.

    Report and connectivity calls succeed on 200 only. Configuration APIs (the
    dictionary words API) pass success_codes to also accept 201 Created and 204 No
    Content; their success comes from the status code, so the body may be empty or
    not JSON. Errors raise EsaHTTPError with the HTTP status and the AsyncOS error
    text, as legacy reported them.
    """
    response = send_request(asset, method, endpoint, params=params, json_body=json_body)
    status = response.status_code
    accepted = success_codes or (REST_RESP_SUCCESS,)
    text = response.text

    if status != REST_RESP_SUCCESS and not text.strip():
        # Empty body, for example 204 No Content or an error without details, even
        # when the content type says JSON
        response_data: Any = {}
    elif "json" in response.headers.get("content-type", ""):
        try:
            response_data = response.json()
        except ValueError:
            parse_error = ERROR_JSON_PARSE.format(raw_text=text)
            if success_codes and status in success_codes:
                # Success comes from the status code; keep the body as information
                response_data = {"message": text}
            elif status not in accepted:
                # Keep the HTTP status (for example a 502 from a gateway)
                raise EsaHTTPError(
                    ERROR_FROM_SERVER.format(status=status, detail=parse_error), status
                ) from None
            else:
                raise ActionFailure(parse_error) from None
    else:
        response_data = text

    if status in ERROR_RESPONSE_MESSAGES:
        asyncos_message = get_asyncos_message(response_data)
        detail = asyncos_message or ERROR_RESPONSE_MESSAGES[status]
        raise EsaHTTPError(
            ERROR_FROM_SERVER.format(status=status, detail=detail),
            status,
            asyncos_message,
        )

    if status in accepted:
        if success_codes and not isinstance(response_data, dict):
            response_data = {"message": response_data} if response_data else {}
        if not isinstance(response_data, dict):
            raise ActionFailure(UNEXPECTED_RESPONSE.format(report_name=response_data))
        return response_data

    asyncos_message = get_asyncos_message(response_data)
    raise EsaHTTPError(
        ERROR_FROM_SERVER.format(
            status=status, detail=asyncos_message or ERROR_OTHER_MESSAGE
        ),
        status,
        asyncos_message,
    )
