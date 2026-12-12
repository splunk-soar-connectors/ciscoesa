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
"""The REST client keeps legacy's status code rules and messages."""

import httpx2
import pytest
from soar_sdk.exceptions import ActionFailure

from src.esa_client import EsaHTTPError, build_url, rest_call

from .conftest import (
    FAKE_PASSWORD,
    FAKE_USERNAME,
    URL,
    Reply,
    asyncos_error,
    make_asset,
)

HEALTH = "/esa/api/v2.0/health"
WORDS = "/esa/api/v2.0/config/dictionaries/SOAR_TEST/words"
CONFIG_CODES = (200, 201, 204)


def test_sends_basic_auth_json_accept_and_the_tls_setting(esa, asset) -> None:
    esa.reply("GET", HEALTH, Reply(body={"data": {}}))

    assert rest_call(asset, HEALTH, params={"device_type": "esa"}) == {"data": {}}

    request = esa.last
    assert request.url == f"{URL}{HEALTH}"
    assert request.auth == (FAKE_USERNAME, FAKE_PASSWORD)
    assert request.headers == {"Accept": "application/json"}
    assert request.query == {"device_type": "esa"}
    assert request.verify is True
    assert request.follow_redirects is True
    assert request.timeout == 60


@pytest.mark.parametrize("method", ["POST", "DELETE"])
def test_changes_do_not_follow_redirects(esa, asset, method) -> None:
    # A followed redirect would turn the change into a GET and report success
    esa.reply(method, WORDS, Reply(status=302))
    with pytest.raises(EsaHTTPError) as error:
        rest_call(asset, WORDS, method=method, success_codes=CONFIG_CODES)

    assert esa.last.follow_redirects is False
    assert error.value.status_code == 302


@pytest.mark.parametrize("verify, expected", [(False, False), (None, True)])
def test_verify_is_off_only_when_the_asset_turns_it_off(esa, verify, expected) -> None:
    esa.reply("GET", HEALTH, Reply(body={}))
    rest_call(make_asset(verify_server_cert=verify), HEALTH)
    assert esa.last.verify is expected


def test_url_slashes_are_stripped_like_legacy() -> None:
    assert (
        build_url(make_asset(url="https://esa.example:6443/"), HEALTH)
        == f"https://esa.example:6443{HEALTH}"
    )


def test_200_object_is_success(esa, asset) -> None:
    esa.reply("GET", HEALTH, Reply(body={"data": {"percentage_cpu_load": 1}}))
    assert rest_call(asset, HEALTH)["data"]["percentage_cpu_load"] == 1


def test_200_non_object_is_failure(esa, asset) -> None:
    esa.reply("GET", HEALTH, Reply(text="ok", content_type="text/plain"))
    with pytest.raises(ActionFailure) as error:
        rest_call(asset, HEALTH)
    assert error.value.message == "Expected response not found for report: ok"


def test_200_unparseable_json_is_failure(esa, asset) -> None:
    esa.reply("GET", HEALTH, Reply(text="{bad", content_type="application/json"))
    with pytest.raises(ActionFailure) as error:
        rest_call(asset, HEALTH)
    assert error.value.message.startswith("Unable to parse the response")


@pytest.mark.parametrize("status", [201, 204])
def test_other_success_codes_fail_for_reports_and_connectivity(
    esa, asset, status
) -> None:
    esa.reply("GET", HEALTH, Reply(status=status))
    with pytest.raises(EsaHTTPError) as error:
        rest_call(asset, HEALTH)
    assert error.value.message == (
        f"API failed. Status code: {status}. Detail: Error returned"
    )


@pytest.mark.parametrize(
    "reply",
    [
        Reply(status=200, body={}),
        Reply(status=200, text="done", content_type="text/plain"),
        Reply(status=201, text="{not json", content_type="application/json"),
        Reply(status=204),
    ],
)
def test_config_success_codes_do_not_depend_on_the_body(esa, asset, reply) -> None:
    esa.reply("DELETE", WORDS, reply)
    result = rest_call(asset, WORDS, method="DELETE", success_codes=CONFIG_CODES)
    assert isinstance(result, dict)


@pytest.mark.parametrize(
    "status, body, detail",
    [
        (401, None, "Invalid username or password"),
        (403, {}, "Forbidden"),
        (
            404,
            asyncos_error(404, "Dictionary does not exist."),
            "Dictionary does not exist.",
        ),
        (
            400,
            {"error": "'x' - term not present in dictionary."},
            "'x' - term not present in dictionary.",
        ),
        (500, {"error": None}, "Internal server error"),
        (418, {}, "Error returned"),
    ],
)
def test_errors_keep_the_status_and_the_asyncos_text(
    esa, asset, status, body, detail
) -> None:
    esa.reply("GET", HEALTH, Reply(status=status, body=body))
    with pytest.raises(EsaHTTPError) as error:
        rest_call(asset, HEALTH)
    assert error.value.status_code == status
    assert error.value.message == f"API failed. Status code: {status}. Detail: {detail}"


def test_undecodable_error_body_keeps_the_http_status(esa, asset) -> None:
    esa.reply(
        "GET",
        WORDS,
        Reply(status=502, text="<html>gw</html>", content_type="application/json"),
    )
    with pytest.raises(EsaHTTPError) as error:
        rest_call(asset, WORDS, success_codes=CONFIG_CODES)
    assert error.value.status_code == 502
    assert "Status code: 502" in error.value.message
    assert "Unable to parse the response" in error.value.message


def test_connection_errors_fail_with_the_legacy_message(esa, asset) -> None:
    esa.reply("GET", HEALTH, httpx2.ConnectError("refused"))
    with pytest.raises(ActionFailure) as error:
        rest_call(asset, HEALTH)
    assert error.value.message == "Connection failed. refused"
