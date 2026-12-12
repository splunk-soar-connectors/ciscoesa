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
from soar_sdk.abstract import SOARClient
from soar_sdk.app import App

from .actions import register_actions
from .asset import Asset
from .test_connectivity import run_test_connectivity


def create_ciscoesa_app() -> App:
    app = App(
        name="Cisco ESA",
        app_type="investigative",
        logo="logo_cisco.svg",
        logo_dark="logo_cisco_dark.svg",
        product_vendor="Cisco",
        product_name="Cisco ESA",
        publisher="Splunk",
        appid="7bf76da9-f31c-448b-906b-7c6de9d3cc70",
        fips_compliant=True,
        encrypt_cache_state=True,
        encrypt_ingest_state=True,
        asset_cls=Asset,
    )

    @app.test_connectivity()
    def test_connectivity(soar: SOARClient, asset: Asset) -> None:
        """Validate credentials provided for connectivity"""
        run_test_connectivity(asset)

    return register_actions(app)


app: App = create_ciscoesa_app()


if __name__ == "__main__":
    app.cli()
