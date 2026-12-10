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
import ipaddress
import re
from datetime import UTC, datetime, timedelta
from typing import Any

from soar_sdk.abstract import SOARClient
from soar_sdk.exceptions import ActionFailure
from soar_sdk.logging import getLogger
from soar_sdk.params import Param, Params

from ..asset import Asset
from ..consts import (
    API_TIME_FORMAT,
    DATE_TIME_FORMAT_ERROR,
    DATE_TIME_VALIDATION_ERROR,
    DEFAULT_LIMIT,
    DEFAULT_OFFSET,
    DEFAULT_SPAN_DAYS,
    EMAIL_FILTER_REPORT_TITLE,
    GET_REPORT_ENDPOINT,
    GET_REPORT_INTERMEDIATE_MESSAGE,
    INPUT_TIME_FORMAT,
    IP_FILTER_REPORT_TITLES,
    ORDER_DIR_ERROR,
    ORDER_DIRECTIONS,
    REPORT_TITLE_ERROR,
    REPORT_TITLE_TO_NAME,
    REPORT_TITLES,
    REPORTS_QUERIED_SUCCESS_MESSAGE,
    SEARCH_VALUE_VALIDATION_FAIL,
    START_TIME_GREATER_THAN_END_TIME,
    VALIDATE_INTEGER_MESSAGE,
    VALIDATE_NON_NEGATIVE_MESSAGE,
    VALIDATE_NON_ZERO_MESSAGE,
)
from ..esa_client import rest_call
from ..params import Flag, Number, OptionalText, Text
from ..results import action_result

logger = getLogger()

# The same check as legacy's phantom.is_email
EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class GetReportParams(Params):
    report_title: Text = Param(
        description="Report Title",
        required=True,
        primary=True,
        value_list=REPORT_TITLES,
        cef_types=["ciscoesa report title"],
    )
    filter_by: OptionalText = Param(
        description="Entity to filter the results", required=False
    )
    filter_value: OptionalText = Param(
        description="Entity value to filter the results", required=False
    )
    starts_with: Flag = Param(
        description="Retrieve items starting with specified filter value",
        required=False,
    )
    start_time: OptionalText = Param(
        description="Start time (YYYY-MM-DDTHH:00)", required=False
    )
    end_time: OptionalText = Param(
        description="End time (YYYY-MM-DDTHH:00)", required=False
    )
    limit: Number = Param(
        description="Maximum number of items to retrieve",
        required=False,
        default=DEFAULT_LIMIT,
    )
    offset: Number = Param(
        description="Starting index of overall result set",
        required=False,
        default=DEFAULT_OFFSET,
    )
    order_by: OptionalText = Param(
        description="The attribute by which to order the data in the response",
        required=False,
    )
    order_dir: OptionalText = Param(
        description="Sort direction of results",
        required=False,
        value_list=ORDER_DIRECTIONS,
    )


def validate_integer(value: Any, key: str, allow_zero: bool = False) -> int:
    """Return the value as an integer, with the legacy checks and messages."""
    try:
        number = float(value)
        if not number.is_integer():
            raise ValueError
        number = int(number)
    except (TypeError, ValueError, OverflowError):
        raise ActionFailure(VALIDATE_INTEGER_MESSAGE.format(key=key)) from None
    if number < 0:
        raise ActionFailure(VALIDATE_NON_NEGATIVE_MESSAGE.format(key=key))
    if not allow_zero and number == 0:
        raise ActionFailure(VALIDATE_NON_ZERO_MESSAGE.format(key=key))
    return number


def parse_date_time(value: str) -> datetime:
    """Parse a YYYY-MM-DDTHH:00 time, with the legacy checks and messages."""
    date_time = value.split("T")
    if len(date_time) <= 1 or len(date_time[1].split(":")) != 2:
        raise ActionFailure(DATE_TIME_FORMAT_ERROR)
    date = date_time[0].split("-")
    if len(date) != 3:
        raise ActionFailure(DATE_TIME_FORMAT_ERROR)
    try:
        # Naive, like the other times here: they are all UTC
        return datetime(  # noqa: DTZ001
            year=int(date[0]),
            month=int(date[1]),
            day=int(date[2]),
            hour=int(date_time[1].split(":")[0]),
        )
    except (TypeError, ValueError, OverflowError):
        raise ActionFailure(DATE_TIME_VALIDATION_ERROR) from None


def _strptime(value: str) -> datetime:
    try:
        return datetime.strptime(value, INPUT_TIME_FORMAT)  # noqa: DTZ007
    except ValueError:
        raise ActionFailure(DATE_TIME_FORMAT_ERROR) from None


def get_time_range(
    start_time: str | None, end_time: str | None, now: datetime
) -> tuple[datetime, datetime]:
    """Return the report's (start, end), filled in the same way as legacy.

    Without times, the report covers the last 249 days. With only one of them,
    it covers 249 days from (or up to) that time, ending no later than now.
    Times are UTC, as the ESA reads them (the API gets them with +00:00).
    """
    span = timedelta(days=DEFAULT_SPAN_DAYS)
    if not start_time and not end_time:
        start_time = (now - span).strftime(INPUT_TIME_FORMAT)
        end_time = now.strftime(INPUT_TIME_FORMAT)
    elif not end_time:
        end = _strptime(start_time) + span
        end_time = min(end, now).strftime(INPUT_TIME_FORMAT)
    elif not start_time:
        start_time = (_strptime(end_time) - span).strftime(INPUT_TIME_FORMAT)

    start = parse_date_time(start_time)
    end = parse_date_time(end_time)
    if start >= end:
        raise ActionFailure(START_TIME_GREATER_THAN_END_TIME)
    return start, end


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def build_report_query(params: GetReportParams, now: datetime) -> dict[str, Any]:
    """Check the parameters and return the report's query parameters, as legacy built them."""
    if params.report_title not in REPORT_TITLE_TO_NAME:
        raise ActionFailure(REPORT_TITLE_ERROR)

    limit = validate_integer(
        DEFAULT_LIMIT if params.limit is None else params.limit, "limit"
    )
    offset = validate_integer(
        DEFAULT_OFFSET if params.offset is None else params.offset,
        "offset",
        allow_zero=True,
    )
    start, end = get_time_range(params.start_time, params.end_time, now)

    filter_by, filter_value = params.filter_by, params.filter_value
    # Without starts_with, IP address reports need an IP address and the Internal
    # Users report needs an email address
    if not params.starts_with and filter_by and filter_value:
        title = params.report_title
        if (title in IP_FILTER_REPORT_TITLES and not _is_ip(filter_value)) or (
            title == EMAIL_FILTER_REPORT_TITLE and not EMAIL_PATTERN.match(filter_value)
        ):
            raise ActionFailure(SEARCH_VALUE_VALIDATION_FAIL)

    query: dict[str, Any] = {
        "device_type": "esa",
        "limit": limit,
        "offset": offset,
        "startDate": start.strftime(API_TIME_FORMAT),
        "endDate": end.strftime(API_TIME_FORMAT),
    }
    if filter_by:
        query["filterBy"] = filter_by
    if filter_value:
        query["filterValue"] = filter_value
    if filter_by and filter_value:
        query["filterOperator"] = "begins_with" if params.starts_with else "is"
    if params.order_by:
        query["orderBy"] = params.order_by
    if params.order_dir:
        if params.order_dir not in ORDER_DIRECTIONS:
            raise ActionFailure(ORDER_DIR_ERROR)
        query["orderDir"] = params.order_dir
    return query


def get_report_action(params: GetReportParams, soar: SOARClient, asset: Asset):
    """Retrieve statistical reports from ESA."""
    try:
        now = datetime.now(UTC).replace(tzinfo=None)
        query = build_report_query(params, now)
        logger.progress(
            GET_REPORT_INTERMEDIATE_MESSAGE.format(report_title=params.report_title)
        )
        endpoint = GET_REPORT_ENDPOINT.format(
            report_name=REPORT_TITLE_TO_NAME[params.report_title]
        )
        report = rest_call(asset, endpoint, params=query)
    except ActionFailure as e:
        return action_result(params, status=False, message=e.message)
    return action_result(
        params,
        status=True,
        message=REPORTS_QUERIED_SUCCESS_MESSAGE,
        data=[report],
    )
