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
"""Dictionary commands over the ESA's SSH CLI, ported from the legacy ciscoesa_helper.py.

The commands, the host key check, the output handling and the messages are the
same as legacy 3.0.3. Each function returns (success, output or error message).
"""

import codecs
import contextlib
import time
from urllib.parse import urlparse

import paramiko
from soar_sdk.logging import getLogger

from .asset import Asset
from .consts import (
    ADD_DICTIONARY_ENTRY_COMMAND,
    COMMIT_COMMAND,
    DICTIONARY_NAME_PATTERN,
    ENABLE_CLUSTERMODE_COMMAND,
    LIST_DICTIONARY_COMMAND,
    REMOVE_DICTIONARY_ENTRY_COMMAND,
    SSH_CONNECT_TIMEOUT,
    SSH_INVALID_DICTIONARY_MESSAGES,
    SSH_OUTPUT_SIZE,
    SSH_PRESS_KEY_MESSAGE,
)

logger = getLogger()

NAME_ERROR = (
    "Dictionary names may contain only letters, numbers, dash, dot, and underscore "
    "(maximum 128 characters)"
)


def _escape(text: str) -> str:
    # Backslashes and double quotes, the same escaping as legacy
    return text.replace("\\", "\\\\").replace('"', '\\"')


def _escape_commit_message(commit_message: str) -> str:
    if not isinstance(commit_message, str) or any(
        character in commit_message for character in ";\r\n"
    ):
        raise ValueError("Commit messages cannot contain semicolons or newlines")
    return _escape(commit_message)


class EsaSsh:
    """Runs CLI commands on the ESA over SSH with the asset's SSH fields."""

    def __init__(self, asset: Asset) -> None:
        self._username = asset.ssh_username
        self._password = asset.ssh_password
        self._host_key = asset.ssh_host_key
        # The SSH host is the host of the asset URL
        self._server = urlparse(asset.url).hostname

    def _connect(self) -> tuple[paramiko.SSHClient | None, str | None]:
        if not self._host_key:
            return None, "SSH host public key is required for dictionary actions"

        client = paramiko.SSHClient()
        # Only the configured host key is trusted
        client.set_missing_host_key_policy(paramiko.RejectPolicy())
        try:
            entry = paramiko.hostkeys.HostKeyEntry.from_line(
                f"{self._server} {self._host_key.strip()}"
            )
            if not entry or not entry.key:
                raise ValueError("Unable to parse SSH host public key")
            client.get_host_keys().add(self._server, entry.key.get_name(), entry.key)
        except Exception as e:
            client.close()
            return None, f"Invalid SSH host public key: {e!s}"

        try:
            client.connect(
                hostname=self._server,
                username=self._username,
                password=self._password,
                allow_agent=False,
                look_for_keys=True,
                timeout=SSH_CONNECT_TIMEOUT,
            )
        except Exception as e:
            logger.debug(f"SSH connection failed: {e!s}")
            client.close()
            return (
                None,
                "SSH connection failed. Verify the SSH credentials and configured host public key",
            )
        return client, None

    def _read_output(
        self, channel: paramiko.Channel, timeout: int
    ) -> tuple[bool, str, int | str | None]:
        """Read the command output until the command ends. Returns (success, output, exit status).

        On a read error the exit status is the error text, as legacy reported it.
        """
        send_password = True
        channel.settimeout(2)
        channel.set_combine_stderr(True)
        # Decode as UTF-8 across reads, so a character split between two reads is kept
        decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        output = ""
        start_time = int(time.time())

        try:
            while True:
                if channel.recv_ready():
                    received = decoder.decode(channel.recv(SSH_OUTPUT_SIZE))
                    if not received:
                        break
                    output += received
                    # The CLI pages long lists: press enter to get the next page
                    if SSH_PRESS_KEY_MESSAGE in received:
                        with contextlib.suppress(OSError):
                            channel.send("\n")
                    # Same as legacy: answer a password prompt once
                    if send_password and self._password:
                        with contextlib.suppress(OSError):
                            channel.send(f"{self._password}\n")
                        send_password = False
                elif timeout and int(time.time()) - start_time >= timeout:
                    return False, "Error: Timeout", None
                elif channel.exit_status_ready() and not channel.recv_ready():
                    break
                time.sleep(1)
        except Exception as e:
            logger.progress(f"Error attempting to retrieve command output: {e}")
            return False, "Error", str(e)

        return (
            True,
            output + decoder.decode(b"", final=True),
            channel.recv_exit_status(),
        )

    def _clean_output(self, output: str) -> str:
        lines = []
        for line in output.splitlines():
            if (
                (self._password and self._password in line)
                or "[sudo] password for" in line
                or line == SSH_PRESS_KEY_MESSAGE
                or line == ""
            ):
                continue
            lines.append(line)
        return "\n".join(lines)

    def send_command(self, command: str, timeout: int = 0) -> tuple[bool, str]:
        client, error = self._connect()
        if client is None:
            return False, error or ""

        exit_status = None
        try:
            channel = client.get_transport().open_session()
            channel.get_pty()
            channel.set_combine_stderr(True)
            channel.exec_command(command)
            success, output, exit_status = self._read_output(channel, timeout)
            output = self._clean_output(output)
            if (
                not success
                or any(message in output for message in SSH_INVALID_DICTIONARY_MESSAGES)
                or exit_status
            ):
                return (
                    False,
                    f"Could not send command: {command}\r\nOutput: {output}\r\nExit Status: {exit_status}",
                )
        except Exception as e:
            return False, f"Error sending command:{command}\r\nDetails:{e}"
        finally:
            client.close()

        return True, output

    def list_dictionary_items(
        self, dictionary_name: str, cluster_mode: bool = False
    ) -> tuple[bool, str]:
        if not DICTIONARY_NAME_PATTERN.fullmatch(dictionary_name):
            return False, NAME_ERROR
        command = ENABLE_CLUSTERMODE_COMMAND if cluster_mode else ""
        command += LIST_DICTIONARY_COMMAND.format(dictionary_name=dictionary_name)
        return self.send_command(command)

    def _change_dictionary(
        self,
        command_template: str,
        dictionary_name: str,
        entry_value: str,
        commit_message: str,
        cluster_mode: bool,
    ) -> tuple[bool, str]:
        if not DICTIONARY_NAME_PATTERN.fullmatch(dictionary_name):
            return False, NAME_ERROR
        try:
            escaped_commit_message = _escape_commit_message(commit_message)
        except ValueError as e:
            return False, str(e)

        command = ENABLE_CLUSTERMODE_COMMAND if cluster_mode else ""
        command += command_template.format(
            dictionary_name=dictionary_name, entry_value=_escape(entry_value)
        )
        command += COMMIT_COMMAND.format(commit_message=escaped_commit_message)
        return self.send_command(command)

    def add_dictionary_item(
        self,
        dictionary_name: str,
        entry_value: str,
        commit_message: str,
        cluster_mode: bool = False,
    ) -> tuple[bool, str]:
        return self._change_dictionary(
            ADD_DICTIONARY_ENTRY_COMMAND,
            dictionary_name,
            entry_value,
            commit_message,
            cluster_mode,
        )

    def remove_dictionary_item(
        self,
        dictionary_name: str,
        entry_value: str,
        commit_message: str,
        cluster_mode: bool = False,
    ) -> tuple[bool, str]:
        return self._change_dictionary(
            REMOVE_DICTIONARY_ENTRY_COMMAND,
            dictionary_name,
            entry_value,
            commit_message,
            cluster_mode,
        )
