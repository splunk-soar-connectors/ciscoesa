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
"""The list, add and remove dictionary item actions.

They use the transport chosen in the asset's dictionary_transport setting: SSH
(the default, as in earlier versions) or the AsyncOS REST API. There is no
automatic fallback between the two.
"""

from typing import Any
from urllib.parse import quote

from soar_sdk.abstract import SOARClient
from soar_sdk.action_results import ActionResult
from soar_sdk.exceptions import ActionFailure
from soar_sdk.logging import getLogger
from soar_sdk.params import Param, Params

from ..asset import Asset
from ..consts import (
    ADD_DICTIONARY_ERROR_MESSAGE,
    ADD_DICTIONARY_SUCCESS_MESSAGE,
    DICTIONARY_COMMIT_MESSAGE_REQUIRED,
    DICTIONARY_DEFAULT_WEIGHT,
    DICTIONARY_NAME_ERROR,
    DICTIONARY_NAME_PATTERN,
    DICTIONARY_REST_COMMIT_MESSAGE,
    DICTIONARY_REST_NOT_FOUND_MESSAGE,
    DICTIONARY_REST_SUCCESS_CODES,
    DICTIONARY_REST_UNEXPECTED_RESPONSE,
    DICTIONARY_REST_UNSUPPORTED_HINT,
    DICTIONARY_TRANSPORT_ERROR,
    DICTIONARY_TRANSPORT_REST,
    DICTIONARY_TRANSPORT_SSH,
    DICTIONARY_TRANSPORTS,
    DICTIONARY_USING_REST_MESSAGE,
    DICTIONARY_WORDS_ENDPOINT,
    LIST_DICTIONARY_ERROR_MESSAGE,
    MODIFY_DICTIONARY_INVALID_ESCAPE_CHAR,
    REMOVE_DICTIONARY_ERROR_MESSAGE,
    REMOVE_DICTIONARY_SUCCESS_MESSAGE,
)
from ..esa_client import EsaHTTPError, rest_call
from ..esa_ssh import EsaSsh
from ..params import Flag, OptionalText, Text
from ..results import action_result

logger = getLogger()

CLUSTER_MODE_DESCRIPTION = "Enable machine mode as cluster on ESA"
COMMIT_MESSAGE_NOTE = (
    " (required when the dictionary transport is SSH, not used with the REST API)"
)


class ListDictionaryItemsParams(Params):
    name: Text = Param(
        description="Name of dictionary to list",
        required=True,
        primary=True,
        cef_types=["ciscoesa dictionary name"],
    )
    cluster_mode: Flag = Param(description=CLUSTER_MODE_DESCRIPTION, required=False)


class AddDictionaryItemParams(Params):
    name: Text = Param(
        description="Name of dictionary to add an item to",
        required=True,
        primary=True,
        cef_types=["ciscoesa dictionary name"],
    )
    value: Text = Param(
        description="Value of entry to add to dictionary",
        required=True,
        primary=True,
        cef_types=["ciscoesa item value"],
    )
    commit_message: OptionalText = Param(
        description=(
            "Commit message to add the item to the dictionary on the server at the "
            "end of this action" + COMMIT_MESSAGE_NOTE
        ),
        required=False,
    )
    cluster_mode: Flag = Param(description=CLUSTER_MODE_DESCRIPTION, required=False)


class RemoveDictionaryItemParams(Params):
    name: Text = Param(
        description="Name of dictionary to remove an item from",
        required=True,
        primary=True,
        cef_types=["ciscoesa dictionary name"],
    )
    value: Text = Param(
        description="Value of entry to remove from dictionary",
        required=True,
        primary=True,
        cef_types=["ciscoesa item value"],
    )
    commit_message: OptionalText = Param(
        description=(
            "Commit message to remove the item from the dictionary on the server at "
            "the end of this action" + COMMIT_MESSAGE_NOTE
        ),
        required=False,
    )
    cluster_mode: Flag = Param(description=CLUSTER_MODE_DESCRIPTION, required=False)


class SshOutputError(ActionFailure):
    """The SSH CLI printed output after a change, which legacy reported as the failure message."""


def get_transport(asset: Asset) -> str:
    # Assets created before this setting existed have no value and keep using SSH
    return asset.dictionary_transport or DICTIONARY_TRANSPORT_SSH


def validate_request(
    asset: Asset,
    dictionary_name: str,
    commit_message: str | None = None,
    requires_commit_message: bool = False,
) -> None:
    """Check the transport, the dictionary name and, for SSH changes, the commit message.

    commit_message is optional because the REST API applies changes immediately
    and does not use it. SSH still needs it for the "commit" command.
    """
    transport = get_transport(asset)
    if transport not in DICTIONARY_TRANSPORTS:
        raise ActionFailure(DICTIONARY_TRANSPORT_ERROR.format(transport=transport))
    # Names made only of dots are dot segments in the REST URL, which would point
    # at a different endpoint
    if not (
        DICTIONARY_NAME_PATTERN.fullmatch(dictionary_name)
        and dictionary_name.strip(".")
    ):
        raise ActionFailure(DICTIONARY_NAME_ERROR)
    if (
        requires_commit_message
        and transport == DICTIONARY_TRANSPORT_SSH
        and not commit_message
    ):
        raise ActionFailure(DICTIONARY_COMMIT_MESSAGE_REQUIRED)


def dictionary_rest_call(
    asset: Asset,
    dictionary_name: str,
    cluster_mode: bool,
    method: str = "GET",
    json_body: Any = None,
) -> dict:
    """Call the AsyncOS dictionary words API (/esa/api/v2.0/config/dictionaries/{name}/words).

    Errors keep the HTTP status and the AsyncOS error text.
    """
    endpoint = DICTIONARY_WORDS_ENDPOINT.format(
        dictionary_name=quote(dictionary_name, safe="")
    )
    query = {"device_type": "esa"}
    if cluster_mode:
        query["mode"] = "cluster"
    try:
        return rest_call(
            asset,
            endpoint,
            method=method,
            params=query,
            json_body=json_body,
            success_codes=DICTIONARY_REST_SUCCESS_CODES,
        )
    except EsaHTTPError as e:
        # A missing dictionary gets 404 "Dictionary does not exist.". A 404
        # "Not Found." (or one without an AsyncOS message) usually means this
        # AsyncOS version has no dictionary REST API, but it can also come from a
        # proxy, so the hint says "may".
        if e.status_code == 404 and e.asyncos_message in (
            None,
            DICTIONARY_REST_NOT_FOUND_MESSAGE,
        ):
            # The ESA text may already end with a period
            raise ActionFailure(
                f"{e.message.rstrip('.')}. {DICTIONARY_REST_UNSUPPORTED_HINT}"
            ) from e
        raise


def parse_ssh_items(output: str) -> list[dict[str, str]]:
    """Parse the 'dictionaryconfig print' CLI output into {"value", "weight"} items, as legacy did."""
    items = []
    for line in output.splitlines():
        if not line.strip():
            continue
        details = line.split(",")
        # Each item is "<value>,<weight>"; a value can contain commas
        if len(details) < 2:
            continue
        items.append({"value": ",".join(details[:-1]), "weight": details[-1].strip()})
    return items


def parse_rest_items(response: Any) -> list[dict[str, str]] | None:
    """Parse the REST words reply ({"data": {"words": [[term, weight], ...]}}) into the SSH item format.

    Smart identifiers (for example *credit) can have a third field, the prefix
    option: ["*credit", 2, "prefix"] or ["*aba", 1, ""]. The prefix is accepted
    but not returned, so the value and weight outputs stay the same as SSH. A
    missing weight is reported as the AsyncOS default weight 1.

    Returns None when the reply has no data.words list or has a row that can't
    be parsed, so a partial or unexpected reply is not reported as a complete (or
    empty) dictionary.
    """
    data = response.get("data") if isinstance(response, dict) else None
    words = data.get("words") if isinstance(data, dict) else None
    if not isinstance(words, list):
        return None
    items = []
    for word in words:
        if isinstance(word, str) and word:
            items.append({"value": word, "weight": str(DICTIONARY_DEFAULT_WEIGHT)})
            continue
        if not (
            isinstance(word, list | tuple)
            and 1 <= len(word) <= 3
            and isinstance(word[0], str)
            and word[0]
            and (len(word) < 3 or isinstance(word[2], str))
        ):
            return None
        weight = word[1] if len(word) >= 2 else DICTIONARY_DEFAULT_WEIGHT
        if isinstance(weight, bool) or not (
            isinstance(weight, int) or (isinstance(weight, str) and weight.isdigit())
        ):
            return None
        items.append({"value": word[0], "weight": str(weight)})
    return items


def list_dictionary_items(
    params: ListDictionaryItemsParams, asset: Asset
) -> list[dict[str, str]]:
    """Return the dictionary's items. Raises ActionFailure with the legacy message."""
    name = params.name
    cluster_mode = bool(params.cluster_mode)
    try:
        validate_request(asset, name)
        logger.progress(f"Listing dictionary entries for: {name}")
        if get_transport(asset) == DICTIONARY_TRANSPORT_REST:
            logger.progress(DICTIONARY_USING_REST_MESSAGE)
            response = dictionary_rest_call(asset, name, cluster_mode)
            items = parse_rest_items(response)
            if items is None:
                raise ActionFailure(
                    DICTIONARY_REST_UNEXPECTED_RESPONSE.format(response=response)
                )
        else:
            success, output = EsaSsh(asset).list_dictionary_items(name, cluster_mode)
            if not success:
                raise ActionFailure(output)
            items = parse_ssh_items(output)
    except ActionFailure as e:
        raise ActionFailure(
            LIST_DICTIONARY_ERROR_MESSAGE.format(dictionary_name=name, error=e.message)
        ) from e
    logger.progress(f"Fetched dictionary entries for: {name}")
    return items


def list_dictionary_items_action(
    params: ListDictionaryItemsParams, soar: SOARClient, asset: Asset
):
    """List all entries of an ESA dictionary."""
    try:
        items = list_dictionary_items(params, asset)
    except ActionFailure as e:
        return action_result(params, status=False, message=e.message)
    # Legacy's message came from the summary: "Total items: N"
    return action_result(
        params,
        status=True,
        message=f"Total items: {len(items)}",
        data=items,
        summary={"total_items": len(items)},
    )


def change_dictionary(
    params: AddDictionaryItemParams | RemoveDictionaryItemParams,
    asset: Asset,
    *,
    remove: bool,
) -> str:
    """Add or remove one entry. Returns the success message; raises ActionFailure otherwise."""
    name = params.name
    value = params.value
    commit_message = params.commit_message
    cluster_mode = bool(params.cluster_mode)
    if remove:
        error_message, success_message = (
            REMOVE_DICTIONARY_ERROR_MESSAGE,
            REMOVE_DICTIONARY_SUCCESS_MESSAGE,
        )
        logger.progress(f"Removing dictionary entry for: {name}")
    else:
        error_message, success_message = (
            ADD_DICTIONARY_ERROR_MESSAGE,
            ADD_DICTIONARY_SUCCESS_MESSAGE,
        )
        logger.progress(f"Adding dictionary entry for: {name}")

    try:
        validate_request(asset, name, commit_message, requires_commit_message=True)
        if get_transport(asset) == DICTIONARY_TRANSPORT_REST:
            logger.progress(DICTIONARY_USING_REST_MESSAGE)
            if remove:
                dictionary_rest_call(
                    asset, name, cluster_mode, "DELETE", {"data": {"words": [value]}}
                )
            else:
                dictionary_rest_call(
                    asset, name, cluster_mode, "POST", {"data": {"words": [[value]]}}
                )
            logger.progress(DICTIONARY_REST_COMMIT_MESSAGE)
        else:
            ssh = EsaSsh(asset)
            change = ssh.remove_dictionary_item if remove else ssh.add_dictionary_item
            success, output = change(name, value, commit_message, cluster_mode)
            if not success or MODIFY_DICTIONARY_INVALID_ESCAPE_CHAR in output:
                raise ActionFailure(output)
            if output:
                # Same as legacy: any CLI output after the change means it failed.
                # Legacy's message was the output alone
                raise SshOutputError(output)
    except SshOutputError:
        raise
    except ActionFailure as e:
        raise ActionFailure(
            error_message.format(dictionary_name=name, error=e.message)
        ) from e

    if remove:
        logger.progress(f"Removed entry from dictionary: {name}")
    else:
        logger.progress(f"Added entry to dictionary: {name}")
    return success_message


def _change_dictionary_action(
    params: AddDictionaryItemParams | RemoveDictionaryItemParams,
    asset: Asset,
    *,
    remove: bool,
) -> ActionResult:
    # The widget shows the message from the data row, so a row is stored for
    # success and failure alike
    try:
        message = change_dictionary(params, asset, remove=remove)
    except ActionFailure as e:
        return action_result(
            params, status=False, message=e.message, data=[{"message": e.message}]
        )
    return action_result(
        params,
        status=True,
        message=message,
        data=[{"message": message}],
        summary={"status": message},
    )


def add_dictionary_item_action(
    params: AddDictionaryItemParams, soar: SOARClient, asset: Asset
):
    """Add an entry to an ESA dictionary."""
    return _change_dictionary_action(params, asset, remove=False)


def remove_dictionary_item_action(
    params: RemoveDictionaryItemParams, soar: SOARClient, asset: Asset
):
    """Remove an entry from an ESA dictionary."""
    return _change_dictionary_action(params, asset, remove=True)
