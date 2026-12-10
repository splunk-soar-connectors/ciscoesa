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
from soar_sdk.asset import AssetField, BaseAsset

from .consts import DICTIONARY_TRANSPORT_REST, DICTIONARY_TRANSPORT_SSH


class Asset(BaseAsset):
    # Field names, order, types and descriptions match the legacy app, so existing
    # assets keep working
    url: str = AssetField(
        description="URL (e.g. https://10.10.10.10:6443)", required=True
    )
    # Optional with a default, as in legacy (None also means verify)
    verify_server_cert: bool | None = AssetField(
        description="Verify server certificate", required=False, default=True
    )
    username: str = AssetField(description="Username", required=True)
    password: str = AssetField(description="Password", required=True, sensitive=True)
    # Optional, as in legacy: assets saved before this setting existed have no value and use SSH
    dictionary_transport: str | None = AssetField(
        description=(
            "Transport for the dictionary actions. SSH uses the SSH fields below. "
            "REST API uses the AsyncOS REST API with the username and password above "
            "(AsyncOS 15.5.1 or later, for example Cisco-hosted ESA)"
        ),
        value_list=[DICTIONARY_TRANSPORT_SSH, DICTIONARY_TRANSPORT_REST],
        required=False,
        default=DICTIONARY_TRANSPORT_SSH,
    )
    ssh_username: str | None = AssetField(
        description=(
            "SSH Username (Used for dictionary related actions when the dictionary "
            "transport is SSH)"
        ),
        required=False,
    )
    ssh_password: str | None = AssetField(
        description=(
            "SSH Password (Used for dictionary related actions when the dictionary "
            "transport is SSH)"
        ),
        required=False,
        sensitive=True,
    )
    ssh_host_key: str | None = AssetField(
        description=(
            "SSH host public key in OpenSSH format (required when the dictionary "
            "transport is SSH, for example: ssh-ed25519 AAAA...)"
        ),
        required=False,
    )
