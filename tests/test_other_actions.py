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
"""decode url, make request and test connectivity."""

import pytest
from soar_sdk.exceptions import ActionFailure

from src.actions.decode_url import DecodeUrlParams, decode_url_action
from src.actions.make_request import EsaMakeRequestParams, make_request_action
from src.test_connectivity import run_test_connectivity

from .conftest import FAKE_PASSWORD, FAKE_USERNAME, Reply

QUOTED = "https%3A%2F%2Fmy.phantom.us%2F4.1%2Fdocs%2Fapp_reference%2Fphantom_ciscoesa"
DECODED = "https://my.phantom.us/4.1/docs/app_reference/phantom_ciscoesa"
HEALTH = "/esa/api/v2.0/health"


@pytest.mark.parametrize(
    "url, message",
    [
        (
            f"http://secure-web.cisco.com/abc123/{QUOTED}",
            "Parsed from secure-web.cisco.com URL and decoded",
        ),
        (
            f"secure-web.cisco.com/abc123/{QUOTED}",
            "Parsed from secure-web.cisco.com URL and decoded",
        ),
        (QUOTED, "Decoded entire URL"),
    ],
)
def test_decode_url_accepts_the_three_legacy_forms(url, message) -> None:
    result = decode_url_action(DecodeUrlParams(encoded_url=url), None, None)
    assert result.get_status() is True
    assert result.get_message() == message
    assert result.get_data() == [{"decoded_url": DECODED}]


def make_request(asset, **params):
    values = {"http_method": "GET", "endpoint": HEALTH, **params}
    return make_request_action(EsaMakeRequestParams(**values), None, asset)


def test_make_request_returns_any_status_with_the_asset_login(esa, asset) -> None:
    esa.reply("GET", HEALTH, Reply(status=404, body={"error": "x"}))
    result = make_request(asset, query_parameters='{"device_type": "esa"}')

    assert result.get_status() is True
    assert result.get_message() == "Status code: 404"
    assert result.get_summary() == {"status_code": 404}
    assert result.get_data()[0]["status_code"] == 404
    assert esa.last.auth == (FAKE_USERNAME, FAKE_PASSWORD)
    assert esa.last.query == {"device_type": "esa"}


def test_make_request_sends_a_json_body(esa, asset) -> None:
    path = "/esa/api/v2.0/config/dictionaries/SOAR_TEST/words"
    esa.reply("POST", path, Reply(status=201, body={}))
    make_request(
        asset, http_method="POST", endpoint=path, body='{"data": {"words": [["w"]]}}'
    )
    assert esa.last.json == {"data": {"words": [["w"]]}}


@pytest.mark.parametrize(
    "endpoint", ["https://evil.example/x", "//evil.example/x", "/a#b", "/a\nb", ""]
)
def test_make_request_only_allows_paths_on_the_asset(
    no_network, asset, endpoint
) -> None:
    result = make_request(asset, endpoint=endpoint)
    assert result.get_status() is False
    assert "Invalid endpoint" in result.get_message()


@pytest.mark.parametrize("header", ["Authorization", "cookie", "Host"])
def test_make_request_refuses_login_and_host_headers(no_network, asset, header) -> None:
    result = make_request(asset, headers=f'{{"{header}": "x"}}')
    assert result.get_status() is False
    assert "can't be set" in result.get_message()


def test_test_connectivity_queries_the_health_api(esa, asset) -> None:
    esa.reply("GET", HEALTH, Reply(body={"data": {}}))
    run_test_connectivity(asset)
    assert esa.last.path == HEALTH


def test_test_connectivity_failure_gives_the_reason(esa, asset) -> None:
    esa.reply("GET", HEALTH, Reply(status=401))
    with pytest.raises(ActionFailure) as error:
        run_test_connectivity(asset)
    assert error.value.message == (
        "Test Connectivity Failed. API failed. Status code: 401. "
        "Detail: Invalid username or password"
    )
