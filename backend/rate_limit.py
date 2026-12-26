"""
PhishGuard — Rate Limiting Configuration
==========================================
Shared rate limiter instance used by all routers.
Separated from main.py to avoid circular imports.
"""

from slowapi import Limiter
from slowapi.util import get_remote_address

# Global rate limiter instance — imported by routers
# Default: 120 requests per minute per IP address
limiter = Limiter(key_func=get_remote_address, default_limits=["120/minute"])
