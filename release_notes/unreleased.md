**Unreleased**

* Added the dictionary_transport asset setting (SSH or REST API, default SSH) so the dictionary actions can use the AsyncOS REST API, for example on Cisco-hosted Secure Email Cloud Gateway (SOARHELP-7487)
* The commit_message parameter of add dictionary item and remove dictionary item is now optional; it is still required when the dictionary transport is SSH and is not used with the REST API
* The REST dictionary actions accept smart identifier entries (for example ["*credit", 2, "prefix"]), and REST API errors keep the HTTP status when the error response cannot be parsed
