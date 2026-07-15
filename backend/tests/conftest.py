"""
Pytest configuration — ensures test environment variables are set before
any application modules are imported during collection.

IMPORTANT: Do NOT import from the application in this file — it must
set env vars BEFORE any Settings() instantiation.
"""

import os as _os


def pytest_configure():
    """Set test env vars before any test module is imported."""
    _os.environ.setdefault("LITELLM_LOCAL_MODEL_COST_MAP", "True")
    # Override .env to ensure auth is enforced during tests
    _os.environ["BYPASS_AUTH"] = "false"
    _os.environ.setdefault("AUTH_WHITELIST", "sk-test-token")
