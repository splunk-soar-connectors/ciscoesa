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
"""The dictionary actions: transport choice, REST calls, SSH results and messages."""

import pytest

from src import esa_client
from src.actions.dictionary import (
    AddDictionaryItemParams,
    ListDictionaryItemsParams,
    RemoveDictionaryItemParams,
    add_dictionary_item_action,
    list_dictionary_items_action,
    remove_dictionary_item_action,
)

from .conftest import Reply, asyncos_error, make_asset, words

WORDS = "/esa/api/v2.0/config/dictionaries/SOAR_TEST/words"
ADDED = "Successfully added entry to dictionary"
REMOVED = "Successfully removed entry from dictionary"


def list_items(asset, **params):
    return list_dictionary_items_action(
        ListDictionaryItemsParams(**{"name": "SOAR_TEST", **params}), None, asset
    )


def add_item(asset, **params):
    values = {"name": "SOAR_TEST", "value": "seedword", "commit_message": "m"}
    return add_dictionary_item_action(
        AddDictionaryItemParams(**{**values, **params}), None, asset
    )


def remove_item(asset, **params):
    values = {"name": "SOAR_TEST", "value": "seedword", "commit_message": "m"}
    return remove_dictionary_item_action(
        RemoveDictionaryItemParams(**{**values, **params}), None, asset
    )


# Transport choice


@pytest.mark.parametrize("transport", ["SSH", None, ""])
def test_ssh_is_used_by_default_and_for_assets_without_the_setting(
    esa, ssh, transport
) -> None:
    ssh.list_reply = (True, "seedword, 1")
    result = list_items(make_asset(dictionary_transport=transport))

    assert result.get_status() is True
    assert ssh.calls == [("list", "SOAR_TEST", False)]
    assert esa.requests == []


def test_ssh_failure_does_not_fall_back_to_rest(esa, ssh) -> None:
    ssh.list_reply = (False, "SSH connection failed. Verify the SSH credentials")
    result = list_items(make_asset())

    assert result.get_status() is False
    assert result.get_message() == (
        'Error occurred while attempting to list dictionary "SOAR_TEST": '
        "SSH connection failed. Verify the SSH credentials"
    )
    assert esa.requests == []


def test_rest_transport_does_not_use_ssh(esa, ssh, rest_asset) -> None:
    esa.reply("GET", WORDS, Reply(body=words(["seedword", 1])))
    result = list_items(rest_asset)

    assert result.get_status() is True
    assert ssh.calls == []


def test_invalid_transport_is_rejected(no_network) -> None:
    result = list_items(make_asset(dictionary_transport="Telnet"))
    assert result.get_status() is False
    assert 'Invalid dictionary transport "Telnet"' in result.get_message()


# Names and commit messages


@pytest.mark.parametrize("name", [".", "..", "...", "bad name", "a;b", "", "x" * 129])
def test_invalid_names_are_rejected(no_network, name) -> None:
    result = list_items(make_asset(dictionary_transport="REST API"), name=name)
    assert result.get_status() is False
    assert "Dictionary names may contain only" in result.get_message()


def test_names_with_dots_are_allowed_and_quoted(esa, rest_asset) -> None:
    esa.reply(
        "GET", "/esa/api/v2.0/config/dictionaries/a.b-c_d/words", Reply(body=words())
    )
    assert list_items(rest_asset, name="a.b-c_d").get_status() is True


@pytest.mark.parametrize("change", [add_item, remove_item])
def test_commit_message_is_required_for_ssh_only(esa, ssh, rest_asset, change) -> None:
    result = change(make_asset(), commit_message="")
    assert result.get_status() is False
    assert "The commit_message parameter is required" in result.get_message()
    assert ssh.calls == []

    esa.reply("POST", WORDS, Reply(status=201, body={"data": {}}))
    esa.reply("DELETE", WORDS, Reply(status=200, body={"data": {}}))
    assert change(rest_asset, commit_message=None).get_status() is True


# REST API


def test_rest_list_returns_value_and_weight_rows(esa, rest_asset) -> None:
    esa.reply(
        "GET",
        WORDS,
        Reply(
            body=words(
                ["seedword", 1],
                ["*credit", 2, "prefix"],
                ["*aba", 1, ""],
                ["eno"],
                "plain",
            )
        ),
    )
    result = list_items(rest_asset)

    assert result.get_status() is True
    assert result.get_message() == "Total items: 5"
    assert result.get_summary() == {"total_items": 5}
    assert result.get_data() == [
        {"value": "seedword", "weight": "1"},
        {"value": "*credit", "weight": "2"},
        {"value": "*aba", "weight": "1"},
        {"value": "eno", "weight": "1"},
        {"value": "plain", "weight": "1"},
    ]
    assert esa.last.query == {"device_type": "esa"}


def test_empty_dictionary_is_success(esa, rest_asset) -> None:
    esa.reply("GET", WORDS, Reply(body=words()))
    result = list_items(rest_asset)
    assert result.get_status() is True
    assert result.get_summary() == {"total_items": 0}


@pytest.mark.parametrize(
    "body",
    [
        {"data": {}},
        {"data": {"words": "x"}},
        words(["a", 1, "prefix", "x"]),
        words(["a", None]),
        words(["a", True]),
        words(["a", "x"]),
        words([1, 1]),
        words([""]),
        words(None),
    ],
)
def test_unexpected_rest_replies_fail_instead_of_listing_partly(
    esa, rest_asset, body
) -> None:
    esa.reply("GET", WORDS, Reply(body=body))
    result = list_items(rest_asset)
    assert result.get_status() is False
    assert "Unexpected response from the AsyncOS REST API" in result.get_message()


@pytest.mark.parametrize(
    "cluster_mode, query", [(False, {}), (True, {"mode": "cluster"})]
)
def test_add_and_remove_bodies_and_cluster_mode(
    esa, rest_asset, cluster_mode, query
) -> None:
    esa.reply("POST", WORDS, Reply(status=201, body={"data": {"message": "added"}}))
    esa.reply("DELETE", WORDS, Reply(status=204))

    added = add_item(rest_asset, value="new word", cluster_mode=cluster_mode)
    assert esa.last.json == {"data": {"words": [["new word"]]}}
    assert esa.last.query == {"device_type": "esa", **query}
    removed = remove_item(rest_asset, value="new word", cluster_mode=cluster_mode)
    assert esa.last.json == {"data": {"words": ["new word"]}}
    assert esa.last.query == {"device_type": "esa", **query}

    assert (added.get_status(), added.get_message()) == (True, ADDED)
    assert added.get_data() == [{"message": ADDED}]
    assert added.get_summary() == {"status": ADDED}
    assert (removed.get_status(), removed.get_message()) == (True, REMOVED)


@pytest.mark.parametrize(
    "cluster_mode, query",
    [(True, {"mode": "cluster"}), ("true", {"mode": "cluster"}), (False, {}), ("", {})],
)
def test_rest_list_sends_cluster_mode_and_reads_the_same_reply(
    esa, rest_asset, cluster_mode, query
) -> None:
    # The AsyncOS API guide shows the same words reply with and without mode=cluster
    esa.reply(
        "GET", WORDS, Reply(body=words(["seedword", 1], ["*credit", 2, "prefix"]))
    )
    result = list_items(rest_asset, cluster_mode=cluster_mode)

    assert esa.last.query == {"device_type": "esa", **query}
    assert result.get_data() == [
        {"value": "seedword", "weight": "1"},
        {"value": "*credit", "weight": "2"},
    ]


# The AsyncOS API guide says mode is required on a cluster and not supported on a
# standalone ESA. The standalone error is the reply of a 16.0.1 lab ESA; the cluster
# one is a placeholder, since the guide doesn't show it and we have no 15.5.1+ cluster.
MODE_ERRORS = {
    True: "Mode is a required parameter for email gateways in cluster mode.",
    False: "Unsupported attribute(s) - mode.",
}
MODE_OK_REPLIES = {
    "GET": Reply(body=words(["seedword", 1])),
    "POST": Reply(status=201, body={"data": {"message": "Added Successfully"}}),
    "DELETE": Reply(body={"data": {"message": "Deleted Successfully"}}),
}


@pytest.fixture
def esa_like(esa, monkeypatch):
    """The fake ESA, answering like a clustered or standalone ESA by the mode it gets."""

    def make(clustered: bool):
        def request(method, url, **kwargs):
            sent_cluster = (kwargs.get("params") or {}).get("mode") == "cluster"
            if sent_cluster == clustered:
                reply = MODE_OK_REPLIES[method]
            else:
                reply = Reply(
                    status=400, body=asyncos_error(400, MODE_ERRORS[clustered])
                )
            esa.replies[(method, WORDS)] = [reply]
            return esa(method, url, **kwargs)

        monkeypatch.setattr(esa_client.httpx2, "request", request)
        return esa

    return make


@pytest.mark.parametrize("action", [list_items, add_item, remove_item])
@pytest.mark.parametrize("clustered", [True, False], ids=["cluster", "standalone"])
@pytest.mark.parametrize("cluster_mode", [True, False], ids=["mode_on", "mode_off"])
def test_rest_cluster_mode_must_match_the_esa(
    esa_like, rest_asset, action, clustered, cluster_mode
) -> None:
    esa = esa_like(clustered)
    result = action(rest_asset, cluster_mode=cluster_mode)

    # Sent as set, once, with no retry in the other mode
    assert len(esa.requests) == 1
    assert (esa.last.query.get("mode") == "cluster") is cluster_mode
    if cluster_mode == clustered:
        assert result.get_status() is True
    else:
        assert result.get_status() is False
        assert result.get_message().endswith(
            f"Status code: 400. Detail: {MODE_ERRORS[clustered]}"
        )


def test_missing_dictionary_keeps_status_and_detail(esa, rest_asset) -> None:
    esa.reply(
        "GET",
        WORDS,
        Reply(status=404, body=asyncos_error(404, "Dictionary does not exist.")),
    )
    message = list_items(rest_asset).get_message()
    assert message.endswith("Status code: 404. Detail: Dictionary does not exist.")
    assert "15.5.1" not in message


@pytest.mark.parametrize("body", [asyncos_error(404, "Not Found."), {}, None])
def test_404_without_dictionary_api_gives_a_hint(esa, rest_asset, body) -> None:
    esa.reply("GET", WORDS, Reply(status=404, body=body))
    message = list_items(rest_asset).get_message()
    assert "Status code: 404" in message
    assert ".." not in message
    assert "may not be available on this ESA (it needs AsyncOS 15.5.1" in message


def test_rest_change_errors_keep_the_legacy_wrapping(esa, rest_asset) -> None:
    esa.reply(
        "DELETE",
        WORDS,
        Reply(
            status=400,
            body=asyncos_error(400, "'notpresent' - term not present in dictionary."),
        ),
    )
    result = remove_item(rest_asset, value="notpresent")
    assert result.get_status() is False
    assert result.get_message() == (
        'Error occurred while attempting to remove dictionary entry from "SOAR_TEST": '
        "API failed. Status code: 400. Detail: 'notpresent' - term not present in dictionary."
    )
    # The widget shows the message from the data row
    assert result.get_data() == [{"message": result.get_message()}]


# SSH


def test_ssh_list_parses_the_cli_output(ssh) -> None:
    ssh.list_reply = (True, "a,b, 2\nseedword, 1\n\nnoweight")
    result = list_items(make_asset(), cluster_mode=True)

    assert ssh.calls == [("list", "SOAR_TEST", True)]
    assert result.get_data() == [
        {"value": "a,b", "weight": "2"},
        {"value": "seedword", "weight": "1"},
    ]


@pytest.mark.parametrize("change, name", [(add_item, "add"), (remove_item, "remove")])
def test_ssh_changes_pass_the_parameters(ssh, change, name) -> None:
    result = change(make_asset(), value="v", commit_message="c", cluster_mode=True)
    assert ssh.calls == [(name, "SOAR_TEST", "v", "c", True)]
    assert result.get_status() is True


def test_ssh_cli_output_after_a_change_fails_with_that_output(ssh) -> None:
    ssh.change_reply = (True, "Duplicate entry")
    result = add_item(make_asset())
    assert result.get_status() is False
    assert result.get_message() == "Duplicate entry"
    assert result.get_data() == [{"message": "Duplicate entry"}]


def test_ssh_invalid_escape_fails_with_the_legacy_wrapping(ssh) -> None:
    ssh.change_reply = (True, "Command contained invalid escape character: \\q")
    result = add_item(make_asset())
    assert result.get_message().startswith(
        'Error occurred while attempting to add dictionary entry to "SOAR_TEST": '
    )


# Parameter values legacy accepted (the app tests send these)


def test_blank_and_numeric_values_are_accepted_like_legacy(ssh) -> None:
    result = add_item(make_asset(), value=12345, cluster_mode="", commit_message="done")
    assert ssh.calls == [("add", "SOAR_TEST", "12345", "done", False)]
    assert result.get_status() is True


@pytest.mark.parametrize(
    "text, expected", [("true", True), ("False", False), ("", False)]
)
def test_cluster_mode_text_is_read_like_legacy(ssh, text, expected) -> None:
    list_items(make_asset(), cluster_mode=text)
    assert ssh.calls[-1] == ("list", "SOAR_TEST", expected)


def test_failed_results_keep_the_parameters(no_network) -> None:
    result = list_items(make_asset(dictionary_transport="x"))
    assert result.get_param()["name"] == "SOAR_TEST"
