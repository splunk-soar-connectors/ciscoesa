**Unreleased**

* Migrated Cisco ESA to the Splunk SOAR SDK app layout
* Added the dictionary_transport asset setting (SSH or REST API, default SSH), so the dictionary actions can run on ESAs without SSH access, such as Cisco-hosted Secure Email Cloud Gateway
* The commit_message parameter is now optional; it is still required when the dictionary transport is SSH
* Added a make request action that calls an AsyncOS REST API endpoint with the asset's login
* Raised the minimum supported Splunk SOAR version to 7.0.0
* Removed Python 3.9 support; the app now supports Python 3.13 and 3.15
* get report uses the current UTC time for a missing start or end time
