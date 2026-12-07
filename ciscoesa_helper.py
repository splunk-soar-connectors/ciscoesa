# File: ciscoesa_helper.py
#
# Copyright (c) 2017-2026 Splunk Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software distributed under
# the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND,
# either express or implied. See the License for the specific language governing permissions
# and limitations under the License.
#
#
import os
import re
import time

import paramiko
from bs4 import UnicodeDammit

import ciscoesa_consts as consts


os.sys.path.insert(0, "{}/paramikossh".format(os.path.dirname(os.path.abspath(__file__))))  # noqa

try:
    from urlparse import urlparse
except Exception:
    from urllib.parse import urlparse

ENABLE_CLUSTERMODE_COMMAND_STR = "clustermode cluster;"
LIST_DICTIONARY_COMMAND_STR = "dictionaryconfig print {dictionary_name};"
ADD_DICTIONARY_ENTRY_COMMAND_STR = 'dictionaryconfig edit {dictionary_name} new "{entry_value}";'
REMOVE_DICTIONARY_ENTRY_COMMAND_STR = 'dictionaryconfig edit {dictionary_name} delete "{entry_value}";'
MODIFY_DICTIONARY_COMMIT_COMMAND_STR = 'commit "{commit_message}";'
DICTIONARY_NAME_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
SSH_FIELD_NAMES = ("SSH username", "SSH password", "SSH host public key")


def _escape_commit_message(commit_message):
    if not isinstance(commit_message, str) or any(character in commit_message for character in ";\r\n"):
        raise ValueError("Commit messages cannot contain semicolons or newlines")
    return commit_message.replace("\\", "\\\\").replace('"', '\\"')


class CiscoEsaHelper:
    OS_LINUX = 0
    OS_MAC = 1

    def __init__(self, connector, username, password, host_key, endpoint):
        self._connector = connector
        self._username = username
        self._password = password
        self._host_key = host_key
        self._endpoint = urlparse(endpoint).hostname
        # True when the last SSH attempt failed because the ESA could not be reached on the SSH port
        # (timeout, connection refused, no route). Auth or host key failures leave this False.
        self.ssh_unreachable = False

    def missing_ssh_fields(self):
        """Return the names of the SSH asset fields that are not configured (empty when SSH is fully configured)."""
        values = (self._username, self._password, self._host_key.strip() if self._host_key else None)
        return [name for name, value in zip(SSH_FIELD_NAMES, values) if not value]

    def is_ssh_configured(self):
        """Return True when the SSH username, password and host public key are all configured."""
        return not self.missing_ssh_fields()

    def _start_connection(self, server):
        user = self._username
        password = self._password

        self._ssh_client = paramiko.SSHClient()
        self._ssh_client.set_missing_host_key_policy(paramiko.RejectPolicy())

        if not self._host_key:
            return False, "SSH host public key is required for dictionary actions", None

        try:
            host_key_entry = paramiko.hostkeys.HostKeyEntry.from_line(f"{server} {self._host_key.strip()}")
            if not host_key_entry or not host_key_entry.key:
                raise ValueError("Unable to parse SSH host public key")
            self._ssh_client.get_host_keys().add(server, host_key_entry.key.get_name(), host_key_entry.key)
        except Exception as e:
            return False, f"Invalid SSH host public key: {e!s}", e

        self.ssh_unreachable = False
        try:
            self._ssh_client.connect(hostname=server, username=user, password=password, allow_agent=False, look_for_keys=True, timeout=30)
        except Exception as e:
            self.ssh_unreachable = self._is_ssh_unreachable(e)
            return False, "SSH connection failed. Verify the SSH credentials and configured host public key", e

        return True, "SSH connection successful", None

    def _is_ssh_unreachable(self, error):
        """Return True when an SSH connect error means no SSH service could be reached on the ESA.

        Socket level errors (TimeoutError, ConnectionRefusedError, NoValidConnectionsError, ...) are OSError
        subclasses. When the TCP connection opens but no SSH server answers (for example a firewall or proxy
        that accepts the port and never sends an SSH banner), paramiko raises SSHException or EOFError before the
        server's SSH version string is received. Authentication and host key errors mean an SSH server was
        reached, so they are never treated as unreachable.
        """
        if isinstance(error, (paramiko.AuthenticationException, paramiko.BadHostKeyException)):
            return False
        if isinstance(error, (OSError, EOFError)):
            return True
        if isinstance(error, paramiko.SSHException):
            transport = self._ssh_client.get_transport() if self._ssh_client else None
            return not getattr(transport, "remote_version", "")
        return False

    def _get_output(self, timeout):
        """
        returns:
            success, data, exit_status
        """
        sendpw = True
        self._shell_channel.settimeout(2)
        self._shell_channel.set_combine_stderr(True)
        output = ""
        stime = int(time.time())

        try:
            while True:
                ctime = int(time.time())
                # data is ready to be received on the channel
                if self._shell_channel.recv_ready():
                    recv_output = UnicodeDammit(self._shell_channel.recv(consts.CISCOESA_OUTPUT_SIZE)).unicode_markup
                    if recv_output:
                        output += recv_output
                        # need to send an enter command to get more of the list
                        if consts.CISCOESA_PRESS_KEY_MESSAGE in recv_output:
                            try:
                                self._shell_channel.send("\n")
                            except OSError:
                                pass
                    else:
                        break

                    # This is pretty messy but it's just the way it is I guess
                    if sendpw and self._password:
                        try:
                            self._shell_channel.send(f"{self._password}\n")
                        except OSError:
                            pass
                        sendpw = False
                elif timeout and ctime - stime >= timeout:
                    return False, "Error: Timeout", None
                elif self._shell_channel.exit_status_ready() and not self._shell_channel.recv_ready():
                    break
                time.sleep(1)
        except Exception as e:
            self._connector.save_progress(f"Error attempting to retrieve command output: {e}")
            return False, "Error", str(e)

        return True, output, self._shell_channel.recv_exit_status()

    def _send_command(self, command, timeout=0):
        """
        Args:
            command: command to send
            timeout: how long to wait before terminating program
        """
        # attempt to establish connection first
        status_code, msg, uname_str = self._start_connection(self._endpoint)
        if not status_code:
            return False, msg, uname_str

        try:
            output = ""
            trans = self._ssh_client.get_transport()
            self._shell_channel = trans.open_session()
            self._shell_channel.get_pty()
            self._shell_channel.set_combine_stderr(True)
            self._shell_channel.exec_command(command)
            success, data, exit_status = self._get_output(timeout)
            output += data
            output = self._clean_stdout(output)
            if (not success) or (any(message in output for message in consts.CISCOESA_INVALID_DICTIONARY_MESSAGE)) or exit_status:
                return False, f"Could not send command: {command}\r\nOutput: {output}\r\nExit Status: {exit_status}", exit_status
        except Exception as e:
            return False, f"Error sending command:{command}\r\nDetails:{e}", exit_status

        return success, output, exit_status

    def _clean_stdout(self, stdout):
        if stdout is None:
            return None

        try:
            lines = []
            for index, line in enumerate(stdout.splitlines()):
                if (
                    (self._password and self._password in line)
                    or ("[sudo] password for" in line)
                    or (line == consts.CISCOESA_PRESS_KEY_MESSAGE)
                    or (line == "")
                ):
                    continue
                lines.append(line)
        except Exception:
            return None

        return "\n".join(lines)

    def list_dictionary_items(self, dictionary_name, cluster_mode=False):
        if not DICTIONARY_NAME_PATTERN.fullmatch(dictionary_name):
            return False, "Dictionary names may contain only letters, numbers, dash, dot, and underscore (maximum 128 characters)", None

        cmd = ""

        if cluster_mode:
            cmd += ENABLE_CLUSTERMODE_COMMAND_STR

        cmd += LIST_DICTIONARY_COMMAND_STR.format(dictionary_name=dictionary_name)

        return self._send_command(cmd)

    def add_dictionary_item(self, dictionary_name, entry_value, commit_message, cluster_mode=False):
        if not DICTIONARY_NAME_PATTERN.fullmatch(dictionary_name):
            return False, "Dictionary names may contain only letters, numbers, dash, dot, and underscore (maximum 128 characters)", None

        try:
            escaped_commit_message = _escape_commit_message(commit_message)
        except ValueError as e:
            return False, str(e), None

        cmd = ""

        if cluster_mode:
            cmd += ENABLE_CLUSTERMODE_COMMAND_STR

        # escape special characters
        escaped_entry = entry_value.replace("\\", "\\\\").replace('"', '\\"')

        cmd += ADD_DICTIONARY_ENTRY_COMMAND_STR.format(dictionary_name=dictionary_name, entry_value=escaped_entry)
        cmd += MODIFY_DICTIONARY_COMMIT_COMMAND_STR.format(commit_message=escaped_commit_message)

        return self._send_command(cmd)

    def remove_dictionary_item(self, dictionary_name, entry_value, commit_message, cluster_mode=False):
        if not DICTIONARY_NAME_PATTERN.fullmatch(dictionary_name):
            return False, "Dictionary names may contain only letters, numbers, dash, dot, and underscore (maximum 128 characters)", None

        try:
            escaped_commit_message = _escape_commit_message(commit_message)
        except ValueError as e:
            return False, str(e), None

        cmd = ""

        if cluster_mode:
            cmd += ENABLE_CLUSTERMODE_COMMAND_STR

        # escape special characters
        escaped_entry = entry_value.replace("\\", "\\\\").replace('"', '\\"')

        cmd += REMOVE_DICTIONARY_ENTRY_COMMAND_STR.format(dictionary_name=dictionary_name, entry_value=escaped_entry)
        cmd += MODIFY_DICTIONARY_COMMIT_COMMAND_STR.format(commit_message=escaped_commit_message)

        return self._send_command(cmd)
