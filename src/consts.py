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
import re

# REST API (esa_client.py). Messages are the legacy ones, so playbooks that check
# action messages keep working.
REQUEST_TIMEOUT = 60
REST_RESP_SUCCESS = 200
# Status codes with a known reason, used when the reply has no AsyncOS error text
ERROR_RESPONSE_MESSAGES = {
    400: "Bad request",
    401: "Invalid username or password",
    403: "Forbidden",
    404: "Not found",
    406: "Not acceptable",
    413: "Payload too large",
    414: "URI too long",
    500: "Internal server error",
    501: "Not implemented",
    502: "Bad gateway",
}
ERROR_OTHER_MESSAGE = "Error returned"
ERROR_SERVER_CONNECTIVITY = "Connection failed"
ERROR_JSON_PARSE = (
    "Unable to parse the response into a dictionary. Response text - {raw_text}"
)
ERROR_FROM_SERVER = "API failed. Status code: {status}. Detail: {detail}"
UNEXPECTED_RESPONSE = "Expected response not found for report: {report_name}"

# test connectivity (test_connectivity.py)
TEST_CONNECTIVITY_ENDPOINT = "/esa/api/v2.0/health"
CONNECTIVITY_TEST_MESSAGE = "Querying endpoint to verify the credentials provided"
TEST_CONNECTIVITY_FAIL = "Test Connectivity Failed"
TEST_CONNECTIVITY_SUCCESS = "Test Connectivity Passed"

# decode url (actions/decode_url.py)
SECURE_WEB_URL_PATTERN = re.compile(
    r"^(https?://)?secure-web\.cisco\.com/.+/(?P<quoted>.+)$"
)
DECODE_URL_PARSED_MESSAGE = "Parsed from secure-web.cisco.com URL and decoded"
DECODE_URL_ENTIRE_MESSAGE = "Decoded entire URL"

# get report (actions/get_report.py)
GET_REPORT_ENDPOINT = "/esa/api/v2.0/reporting/{report_name}"
# Report title (the parameter value) -> AsyncOS report name
REPORT_TITLE_TO_NAME = {
    "Internal Users": "mail_users_detail",
    "Incoming Mail: Domains": "mail_incoming_domain_detail",
    "Incoming Mail: IP Addresses": "mail_incoming_ip_hostname_detail",
    "Incoming Mail: Network Owners": "mail_incoming_network_detail",
    "Outgoing Senders: Domains": "mail_sender_domain_detail",
    "Outgoing Senders: IP Addresses": "mail_sender_ip_hostname_detail",
    "Outgoing Destinations": "mail_destination_domain_detail",
    "Outgoing Content Filters": "mail_content_filter_outgoing",
    "Virus Types": "mail_virus_type_detail",
    "Inbound SMTP Authentication": "mail_authentication_incoming_domain",
    "DLP Outgoing Policy": "mail_dlp_outgoing_policy_detail",
}
REPORT_TITLES = list(REPORT_TITLE_TO_NAME)
# The filter value of these reports must be an IP address or an email address
IP_FILTER_REPORT_TITLES = (
    "Incoming Mail: IP Addresses",
    "Outgoing Senders: IP Addresses",
)
EMAIL_FILTER_REPORT_TITLE = "Internal Users"
ORDER_DIRECTIONS = ["asc", "desc"]
DEFAULT_LIMIT = 10
DEFAULT_OFFSET = 0
DEFAULT_SPAN_DAYS = 249
INPUT_TIME_FORMAT = "%Y-%m-%dT%H:00"
API_TIME_FORMAT = "%Y-%m-%dT%H:00+00:00"
REPORT_TITLE_ERROR = "Please provide valid value for 'report title' parameter"
ORDER_DIR_ERROR = "Please provide valid value for 'order dir' parameter"
DATE_TIME_FORMAT_ERROR = "Date and time must be in YYYY-MM-DDTHH:00 format"
DATE_TIME_VALIDATION_ERROR = "Entered date and time is in the incorrect format"
START_TIME_GREATER_THAN_END_TIME = "The start time must be less than the end time"
SEARCH_VALUE_VALIDATION_FAIL = "Parameter 'filter_value' failed validation"
VALIDATE_INTEGER_MESSAGE = "Please provide a valid integer value in the {key} parameter"
VALIDATE_NON_NEGATIVE_MESSAGE = (
    "Please provide a valid non-negative integer value in the {key} parameter"
)
VALIDATE_NON_ZERO_MESSAGE = "Please provide non-zero positive integer in {key}"
GET_REPORT_INTERMEDIATE_MESSAGE = "Querying report '{report_title}'"
REPORTS_QUERIED_SUCCESS_MESSAGE = "Report queried successfully"

# Dictionary actions (actions/dictionary.py, esa_ssh.py)
DICTIONARY_TRANSPORT_SSH = "SSH"
DICTIONARY_TRANSPORT_REST = "REST API"
DICTIONARY_TRANSPORTS = (DICTIONARY_TRANSPORT_SSH, DICTIONARY_TRANSPORT_REST)
DICTIONARY_NAME_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
DICTIONARY_WORDS_ENDPOINT = "/esa/api/v2.0/config/dictionaries/{dictionary_name}/words"
DICTIONARY_REST_SUCCESS_CODES = (200, 201, 204)
DICTIONARY_DEFAULT_WEIGHT = 1
DICTIONARY_NAME_ERROR = (
    "Dictionary names may contain only letters, numbers, dash, dot, and underscore "
    "(maximum 128 characters) and cannot consist only of dots"
)
DICTIONARY_TRANSPORT_ERROR = (
    'Invalid dictionary transport "{transport}" in the asset configuration. '
    'Use "SSH" or "REST API"'
)
DICTIONARY_USING_REST_MESSAGE = (
    "Dictionary transport is REST API, using the AsyncOS REST API"
)
DICTIONARY_COMMIT_MESSAGE_REQUIRED = (
    "The commit_message parameter is required when the dictionary transport is SSH"
)
# A 404 with this AsyncOS message (or none) usually means no dictionary REST API
DICTIONARY_REST_NOT_FOUND_MESSAGE = "Not Found."
DICTIONARY_REST_UNSUPPORTED_HINT = (
    "The dictionary REST API may not be available on this ESA (it needs AsyncOS "
    "15.5.1 or later). On older AsyncOS versions, set the dictionary transport to SSH"
)
DICTIONARY_REST_UNEXPECTED_RESPONSE = (
    "Unexpected response from the AsyncOS REST API: {response}"
)
DICTIONARY_REST_COMMIT_MESSAGE = (
    "Using the AsyncOS REST API, changes are applied immediately and the commit "
    "message is not used"
)
LIST_DICTIONARY_ERROR_MESSAGE = (
    'Error occurred while attempting to list dictionary "{dictionary_name}": {error}'
)
ADD_DICTIONARY_SUCCESS_MESSAGE = "Successfully added entry to dictionary"
ADD_DICTIONARY_ERROR_MESSAGE = (
    'Error occurred while attempting to add dictionary entry to "{dictionary_name}": '
    "{error}"
)
REMOVE_DICTIONARY_SUCCESS_MESSAGE = "Successfully removed entry from dictionary"
REMOVE_DICTIONARY_ERROR_MESSAGE = (
    "Error occurred while attempting to remove dictionary entry from "
    '"{dictionary_name}": {error}'
)
MODIFY_DICTIONARY_INVALID_ESCAPE_CHAR = "Command contained invalid escape character:"

# SSH CLI (esa_ssh.py), the same commands as legacy
SSH_PORT = 22
SSH_CONNECT_TIMEOUT = 30
SSH_OUTPUT_SIZE = 8192
SSH_PRESS_KEY_MESSAGE = "-Press Any Key For More-"
SSH_INVALID_DICTIONARY_MESSAGES = (
    "does not exist",
    "Invalid arguments",
    "missing feature key: clustermode",
)
ENABLE_CLUSTERMODE_COMMAND = "clustermode cluster;"
LIST_DICTIONARY_COMMAND = "dictionaryconfig print {dictionary_name};"
ADD_DICTIONARY_ENTRY_COMMAND = (
    'dictionaryconfig edit {dictionary_name} new "{entry_value}";'
)
REMOVE_DICTIONARY_ENTRY_COMMAND = (
    'dictionaryconfig edit {dictionary_name} delete "{entry_value}";'
)
COMMIT_COMMAND = 'commit "{commit_message}";'

# make request (actions/make_request.py)
# The asset supplies the login and the host, so these headers can't be set
MAKE_REQUEST_BLOCKED_HEADERS = frozenset({"authorization", "cookie", "host"})
