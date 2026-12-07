### Dictionary actions: SSH or AsyncOS REST API

The **list dictionary items**, **add dictionary item** and **remove dictionary item** actions use the transport selected in the **dictionary_transport** asset setting:

- **SSH** (default): the actions use SSH (port 22) with the SSH username, SSH password and SSH host public key, as in earlier versions. Existing assets without this setting keep using SSH.
- **REST API**: the actions use the AsyncOS REST API (the same API and credentials used by **test connectivity**). Use this for ESAs that do not allow direct SSH access, such as Cisco-hosted Secure Email Cloud Gateway (CES). The SSH fields are not used.

There is no automatic fallback between the two: errors from the selected transport are reported as they are.

When using the REST API:

- The dictionary REST API is available on newer AsyncOS versions (verified on 15.5.1 and 16.0.1; not available on 14.2). On older versions, use SSH.
- The asset user needs the Administrator role (or Cloud Administrator on Cisco-hosted ESA) for all three dictionary actions, including **list dictionary items**: the AsyncOS configuration APIs support only these roles. **test connectivity** uses a different API, so it can pass even when the user cannot access dictionaries. See the [AsyncOS API guide](https://www.cisco.com/c/en/us/td/docs/security/esa/esa16-0/api_guide/b_Secure_Email_API_Guide_16-0/b_ESA_API_Guide_chapter_010.html).
- Changes are applied immediately, so the **commit_message** parameter is optional and not used. With SSH, **commit_message** is required for **add dictionary item** and **remove dictionary item**.
