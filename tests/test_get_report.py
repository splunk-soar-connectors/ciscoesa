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
"""get report: the legacy parameter checks, time range and query parameters."""

from datetime import datetime

import pytest
from soar_sdk.exceptions import ActionFailure

from src.actions.get_report import (
    GetReportParams,
    build_report_query,
    get_report_action,
)

from .conftest import Reply

# Naive UTC, as the action passes it
NOW = datetime(2026, 12, 10, 9, 30)  # noqa: DTZ001
REPORT = "/esa/api/v2.0/reporting/mail_incoming_ip_hostname_detail"
# A reply in the AsyncOS reporting API shape
REPORT_REPLY = {
    "meta": {"totalCount": -1},
    "data": {
        "type": "mail_incoming_ip_hostname_detail",
        "resultSet": {"total_recipients": [{"10.1.16.99": 42}]},
    },
}


def query(**params):
    values = {"report_title": "Incoming Mail: IP Addresses", **params}
    return build_report_query(GetReportParams(**values), NOW)


def error_of(**params) -> str:
    with pytest.raises(ActionFailure) as error:
        query(**params)
    return error.value.message


def test_defaults_query_the_last_249_days() -> None:
    assert query() == {
        "device_type": "esa",
        "limit": 10,
        "offset": 0,
        "startDate": "2026-04-05T09:00+00:00",
        "endDate": "2026-12-10T09:00+00:00",
    }


def test_blank_optional_values_mean_not_given() -> None:
    # The app tests send "" for parameters they do not set
    assert (
        query(limit="", offset="", start_time="", end_time="", filter_by="") == query()
    )


def test_only_start_time_spans_249_days_but_not_past_now() -> None:
    assert query(start_time="2026-01-01T05:00")["endDate"] == "2026-09-07T05:00+00:00"
    assert query(start_time="2026-11-01T05:00")["endDate"] == "2026-12-10T09:00+00:00"


def test_only_end_time_spans_249_days_back() -> None:
    assert query(end_time="2026-09-07T05:00")["startDate"] == "2026-01-01T05:00+00:00"


@pytest.mark.parametrize(
    "params, message",
    [
        (
            {"start_time": "2026-01-01"},
            "Date and time must be in YYYY-MM-DDTHH:00 format",
        ),
        ({"end_time": "bad"}, "Date and time must be in YYYY-MM-DDTHH:00 format"),
        (
            {"start_time": "2026-02-30T00:00", "end_time": "2026-03-01T00:00"},
            "Entered date and time is in the incorrect format",
        ),
        (
            {"start_time": "2026-03-01T00:00", "end_time": "2026-03-01T00:00"},
            "The start time must be less than the end time",
        ),
        ({"limit": 0}, "Please provide non-zero positive integer in limit"),
        (
            {"limit": -1},
            "Please provide a valid non-negative integer value in the limit parameter",
        ),
        ({"limit": 1.5}, "Please provide a valid integer value in the limit parameter"),
        (
            {"offset": "abc"},
            "Please provide a valid integer value in the offset parameter",
        ),
        ({"order_dir": "up"}, "Please provide valid value for 'order dir' parameter"),
        (
            {"report_title": "Nope"},
            "Please provide valid value for 'report title' parameter",
        ),
    ],
)
def test_invalid_values_fail_with_legacy_messages(params, message) -> None:
    assert error_of(**params) == message


def test_offset_zero_and_numeric_text_are_accepted() -> None:
    assert query(limit="25", offset=0)["limit"] == 25


@pytest.mark.parametrize(
    "title, value, valid",
    [
        ("Incoming Mail: IP Addresses", "10.1.17.25", True),
        ("Outgoing Senders: IP Addresses", "2001:db8::1", True),
        ("Incoming Mail: IP Addresses", "example.com", False),
        ("Internal Users", "user@example.com", True),
        ("Internal Users", "user", False),
        ("Incoming Mail: Domains", "anything", True),
    ],
)
def test_filter_value_is_checked_for_ip_and_user_reports(title, value, valid) -> None:
    params = {"report_title": title, "filter_by": "x", "filter_value": value}
    if valid:
        assert query(**params)["filterOperator"] == "is"
    else:
        assert error_of(**params) == "Parameter 'filter_value' failed validation"


def test_starts_with_skips_the_check_and_uses_begins_with() -> None:
    result = query(filter_by="ip", filter_value="10.1", starts_with=True)
    assert result["filterOperator"] == "begins_with"
    assert result["filterValue"] == "10.1"


def test_order_parameters_are_sent() -> None:
    result = query(order_by="total_recipients", order_dir="desc")
    assert (result["orderBy"], result["orderDir"]) == ("total_recipients", "desc")


def test_action_returns_the_report_as_it_came(esa, asset) -> None:
    esa.reply("GET", REPORT, Reply(body=REPORT_REPLY))
    result = get_report_action(
        GetReportParams(report_title="Incoming Mail: IP Addresses"), None, asset
    )
    assert result.get_status() is True
    assert result.get_message() == "Report queried successfully"
    assert result.get_data() == [REPORT_REPLY]
    assert esa.last.query["device_type"] == "esa"


def test_action_failure_keeps_the_legacy_message_and_params(esa, asset) -> None:
    esa.reply("GET", REPORT, Reply(status=401))
    result = get_report_action(
        GetReportParams(report_title="Incoming Mail: IP Addresses"), None, asset
    )
    assert result.get_status() is False
    assert result.get_message() == (
        "API failed. Status code: 401. Detail: Invalid username or password"
    )
    assert result.get_param()["report_title"] == "Incoming Mail: IP Addresses"
