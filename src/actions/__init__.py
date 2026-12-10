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
from soar_sdk.action_results import MakeRequestOutput
from soar_sdk.app import App

from ..outputs import (
    DecodeUrlOutput,
    DictionaryChangeOutput,
    DictionaryChangeSummary,
    DictionaryItemOutput,
    GetReportOutput,
    ListDictionaryItemsSummary,
)
from ..views.dictionary import display_dictionary_change, display_dictionary_items
from .decode_url import DecodeUrlParams, decode_url_action
from .dictionary import (
    AddDictionaryItemParams,
    ListDictionaryItemsParams,
    RemoveDictionaryItemParams,
    add_dictionary_item_action,
    list_dictionary_items_action,
    remove_dictionary_item_action,
)
from .get_report import GetReportParams, get_report_action
from .make_request import make_request_action

GET_REPORT_VERBOSE = (
    'This action is used to query "Query-based Reports" which counts various events '
    "in your appliance against a user-specified entity such as IP address, domain "
    "name, etc. for a specified duration.<br>If <b>start_time</b> and <b>end_time</b> "
    "are not given, then the report will be queried for the last 250 days.<br>If "
    "either <b>start_time</b> or <b>end_time</b> is provided, then the report will be "
    "queried for 250 days relative to the given parameter.<br>Following is the "
    "mapping of the report title and its corresponding entity that can be provided "
    "to filter reports:<table><tbody><tr class='plain'><th>Report Title</th><th>Entity "
    "Value</th></tr><tr><td>Internal Users</td><td>Email ID of the internal user "
    "(e.g. user@example.com)</td></tr><tr><td>Incoming Mail: Domains</td><td>Domain "
    "name (e.g. abc.com)</td></tr><tr><td>Incoming Mail: IP Addresses</td><td>IPv4 "
    "or IPv6 address</td></tr><tr><td>Incoming Mail: Network Owners</td><td>Name of "
    "the network owner (e.g. Xyz Corporation)</td></tr><tr><td>Outgoing Senders: "
    "Domains</td><td>Domain name (e.g. abc.com)</td></tr><tr><td>Outgoing Senders: IP "
    "Addresses</td><td>IPv4 or IPv6 address</td></tr><tr><td>Outgoing "
    "Destinations</td><td>Domain name (e.g. abc.com)</td></tr><tr><td>Outgoing "
    "Content Filters</td><td>Name of the outgoing Content Filter</td></tr><tr><td>Virus "
    "Types</td><td>Name of virus</td></tr><tr><td>Inbound SMTP "
    "Authentication</td><td>Domain name (e.g. abc.com)</td></tr><tr><td>Data Loss "
    "Prevention (DLP) Outgoing Policy</td><td>Name of the DLP "
    "policy</td></tr></tbody></table><br>The action supports limiting the number of "
    "items returned using the <b>limit</b> parameter. If the <b>limit</b> parameter "
    "is 0, then the action will fetch no data for the selected report(s). If the limit "
    "is not specified, the action will fetch by default 10 items for all specified "
    "reports. For a particular report, if the limit specified is greater than the "
    "available data, the action will fetch all data for that report."
)

DECODE_URL_VERBOSE = (
    'Parse and decode URL from "secure-web.cisco.com" to get the redirected URL.'
    "<ul><li>It will accept the entire URL:<p><code>http://secure-web.cisco.com/"
    "{random_chars}/https%3A%2F%2Fmy.phantom.us%2F4.1%2Fdocs%2Fapp_reference%2F"
    "phantom_ciscoesa</code></li><li>Everything except the protocol:<p><code>"
    "secure-web.cisco.com/{random_chars}/https%3A%2F%2Fmy.phantom.us%2F4.1%2Fdocs%2F"
    "app_reference%2Fphantom_ciscoesa</code></li><li>Or just the quoted section:<p>"
    "<code>https%3A%2F%2Fmy.phantom.us%2F4.1%2Fdocs%2Fapp_reference%2F"
    "phantom_ciscoesa</code></li></ul>"
)


def register_actions(app: App) -> App:
    """Register every Cisco ESA action on the given app and return it.

    Names, identifiers, types, read-only flags, descriptions and widgets match the
    legacy app, so playbooks keep working. Registered in the legacy order.
    """
    app.register_action(
        action=decode_url_action,
        name="decode url",
        identifier="decode_url",
        params_class=DecodeUrlParams,
        output_class=DecodeUrlOutput,
        description="Process Cisco encoded URL",
        verbose=DECODE_URL_VERBOSE,
        action_type="investigate",
        read_only=True,
        render_as="table",
    )
    app.register_action(
        action=get_report_action,
        name="get report",
        identifier="get_report",
        params_class=GetReportParams,
        output_class=GetReportOutput,
        description="Retrieve statistical reports from ESA",
        verbose=GET_REPORT_VERBOSE,
        action_type="investigate",
        read_only=True,
        render_as="json",
    )
    app.register_action(
        action=list_dictionary_items_action,
        name="list dictionary items",
        identifier="list_dictionary_items",
        params_class=ListDictionaryItemsParams,
        output_class=DictionaryItemOutput,
        description="List all entries of an ESA dictionary",
        action_type="investigate",
        read_only=True,
        summary_type=ListDictionaryItemsSummary,
        view_handler=display_dictionary_items,
        view_template="ciscoesa_list_dictionary_items.html",
    )
    app.register_action(
        action=add_dictionary_item_action,
        name="add dictionary item",
        identifier="add_dictionary_item",
        params_class=AddDictionaryItemParams,
        output_class=DictionaryChangeOutput,
        description="Add an entry to an ESA dictionary",
        verbose=(
            "Per the documentation, the action will handle escaping special regex "
            "character prior to adding to the dictionary."
        ),
        action_type="contain",
        read_only=False,
        summary_type=DictionaryChangeSummary,
        view_handler=display_dictionary_change,
        view_template="ciscoesa_add_remove_dictionary_item.html",
    )
    app.register_action(
        action=remove_dictionary_item_action,
        name="remove dictionary item",
        identifier="remove_dictionary_item",
        params_class=RemoveDictionaryItemParams,
        output_class=DictionaryChangeOutput,
        description="Remove an entry from an ESA dictionary",
        verbose=(
            "Per the documentation, the action will handle escaping special regex "
            "character prior to removing from the dictionary."
        ),
        action_type="correct",
        read_only=False,
        summary_type=DictionaryChangeSummary,
        view_handler=display_dictionary_change,
        view_template="ciscoesa_add_remove_dictionary_item.html",
    )
    # New in the SDK app: the SDK's standard make request action
    app.make_request(output_class=MakeRequestOutput)(make_request_action)
    return app
