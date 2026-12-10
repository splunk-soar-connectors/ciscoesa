**Unreleased**

* Added the dictionary_transport asset setting (SSH or REST API, default SSH) so the dictionary actions can use the AsyncOS REST API, for example on Cisco-hosted Secure Email Cloud Gateway (SOARHELP-7487)
* The commit_message parameter of add dictionary item and remove dictionary item is now optional; it is still required when the dictionary transport is SSH and is not used with the REST API
* The REST dictionary actions accept smart identifier entries (for example ["*credit", 2, "prefix"]), and REST API errors keep the HTTP status when the error response cannot be parsed
* Migrated Cisco ESA to the Splunk SOAR SDK app layout
* Added a make request action that calls an AsyncOS REST API endpoint with the asset's login
* Raised the minimum supported Splunk SOAR version to 7.0.0
* Removed Python 3.9 support; the app now supports Python 3.13 and 3.15
* get report fills in a missing start or end time from the current UTC time
