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
"""Checks how the actions and asset are registered, which is what ends up in manifest.json."""

import pytest

from src.app import app
from src.asset import Asset
from src.report_datapaths import REPORT_DATAPATHS


def _action(identifier: str) -> dict:
    return app.actions_manager.get_action(identifier).meta.model_dump()


def _datapaths(identifier: str) -> set[str]:
    return {field["data_path"] for field in _action(identifier)["output"]}


def test_app_has_the_legacy_actions_and_make_request() -> None:
    assert set(app.actions_manager.get_actions()) == {
        "test_connectivity",
        "decode_url",
        "get_report",
        "list_dictionary_items",
        "add_dictionary_item",
        "remove_dictionary_item",
        # New in the SDK app
        "make_request",
    }


@pytest.mark.parametrize(
    "identifier, name, action_type, read_only, params",
    [
        ("decode_url", "decode url", "investigate", True, ["encoded_url"]),
        (
            "get_report",
            "get report",
            "investigate",
            True,
            [
                "report_title",
                "filter_by",
                "filter_value",
                "starts_with",
                "start_time",
                "end_time",
                "limit",
                "offset",
                "order_by",
                "order_dir",
            ],
        ),
        (
            "list_dictionary_items",
            "list dictionary items",
            "investigate",
            True,
            ["name", "cluster_mode"],
        ),
        (
            "add_dictionary_item",
            "add dictionary item",
            "contain",
            False,
            ["name", "value", "commit_message", "cluster_mode"],
        ),
        (
            "remove_dictionary_item",
            "remove dictionary item",
            "correct",
            False,
            ["name", "value", "commit_message", "cluster_mode"],
        ),
    ],
)
def test_actions_match_legacy(identifier, name, action_type, read_only, params) -> None:
    action = _action(identifier)
    assert action["action"] == name
    assert action["type"] == action_type
    assert action["read_only"] is read_only
    assert list(action["parameters"]) == params


def test_parameter_types_match_legacy() -> None:
    report = _action("get_report")["parameters"]
    assert report["limit"]["data_type"] == "numeric"
    assert report["limit"]["default"] == 10
    assert report["offset"]["default"] == 0
    assert report["starts_with"]["data_type"] == "boolean"
    assert report["report_title"]["required"] is True
    assert report["order_dir"]["value_list"] == ["asc", "desc"]
    add = _action("add_dictionary_item")["parameters"]
    assert add["commit_message"]["required"] is False
    assert add["value"]["contains"] == ["ciscoesa item value"]
    assert add["cluster_mode"]["data_type"] == "boolean"


def test_dictionary_and_decode_outputs_match_legacy() -> None:
    assert {
        "action_result.data.*.value",
        "action_result.data.*.weight",
        "action_result.summary.total_items",
    } <= _datapaths("list_dictionary_items")
    assert {
        "action_result.data.*.message",
        "action_result.summary.status",
    } <= _datapaths("add_dictionary_item")
    assert "action_result.data.*.decoded_url" in _datapaths("decode_url")


def test_get_report_lists_the_legacy_datapaths() -> None:
    paths = _datapaths("get_report")
    assert {f"action_result.data.*.{path}" for path, _, _ in REPORT_DATAPATHS} <= paths
    assert len(REPORT_DATAPATHS) == 224


def test_dictionary_actions_keep_their_widgets() -> None:
    assert _action("list_dictionary_items")["render"]["view"].endswith(
        "display_dictionary_items"
    )
    for identifier in ("add_dictionary_item", "remove_dictionary_item"):
        assert _action(identifier)["render"]["view"].endswith(
            "display_dictionary_change"
        )


def test_asset_fields_match_legacy() -> None:
    fields = Asset.to_json_schema()
    assert list(fields) == [
        "url",
        "verify_server_cert",
        "username",
        "password",
        "dictionary_transport",
        "ssh_username",
        "ssh_password",
        "ssh_host_key",
    ]
    assert fields["password"]["data_type"] == "password"
    assert fields["ssh_password"]["data_type"] == "password"
    assert fields["dictionary_transport"]["value_list"] == ["SSH", "REST API"]
    assert fields["dictionary_transport"]["default"] == "SSH"
    assert fields["dictionary_transport"]["required"] is False
    assert fields["verify_server_cert"]["required"] is False
