### Dictionary actions: SSH and AsyncOS REST API

The **list dictionary items**, **add dictionary item** and **remove dictionary item** actions use SSH (port 22) by default and fall back to the AsyncOS REST API (the same API used by **test connectivity**):

- If the SSH username, SSH password and SSH host public key are configured, the action uses SSH, as in earlier versions. If the ESA cannot be reached on the SSH port (connection timeout or refused, or no SSH service answering on the port), the action falls back to the REST API. SSH authentication and host key errors are reported without falling back.
- If the SSH fields are not configured, the action uses the REST API directly. Use this for ESAs that do not allow direct SSH access, such as Cisco-hosted Secure Email Cloud Gateway (CES). Leaving the SSH fields blank avoids waiting for the SSH connection timeout.
- If only some of the SSH fields are configured, the action uses the REST API and the action log names the missing SSH fields.
- The dictionary REST API is available on newer AsyncOS versions (verified on 15.5.1 and 16.0.1; not available on 14.2). On older versions, configure SSH.
- With the REST API, changes are applied immediately, so the **commit_message** parameter is not used.
