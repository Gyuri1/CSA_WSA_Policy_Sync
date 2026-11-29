"""
sync_api_credentials.py
API credentials & connection settings for the CSA -> WSA policy sync.
Protect this file:  chmod 600 sync_api_credentials.py
Every value can be overridden by an environment variable with the same name.
"""
import os

# ---------------- Cisco Secure Access ----------------
# Required API key scopes (read-only is enough):
#   policies.rules:read, policies.contentCategories:read,
#   policies.destinationLists:read, reports.utilities:read
CSA_API_KEY = os.getenv("CSA_API_KEY", "XX")
CSA_API_SECRET = os.getenv("CSA_API_SECRET", "XX")
CSA_BASE_URL = os.getenv("CSA_BASE_URL", "https://api.sse.cisco.com")
CSA_TOKEN_URL = os.getenv("CSA_TOKEN_URL", "https://api.sse.cisco.com/auth/v2/token")

# ---------------- Cisco Secure Web Appliance ----------------
# The WSA user needs an administrative role (read-only roles cannot modify config)
WSA_HOST = os.getenv("WSA_HOST", "wsa.company.com")
WSA_PORT = int(os.getenv("WSA_PORT", "6443"))          # AsyncOS API HTTPS port
WSA_USERNAME = os.getenv("WSA_USERNAME", "apiadmin")
WSA_PASSWORD = os.getenv("WSA_PASSWORD", "password")
# True | False | "/path/to/ca_bundle.pem"
WSA_VERIFY_SSL = os.getenv("WSA_VERIFY_SSL", "False")
WSA_VERIFY_SSL = {"true": True, "false": False}.get(WSA_VERIFY_SSL.lower(), WSA_VERIFY_SSL)