"""Demo mode support.

When DEMO_MODE is enabled, a shared demo account is created on startup if it
does not exist yet. This lets the app run on hosts with non-persistent storage
(e.g. a free tier that wipes the disk on restart): every restart recreates the
demo account, so the public demo always works.
"""
from schemas.user import UserCreate
from services.auth_service import AuthService
from utils.config import settings


def ensure_demo_user() -> bool:
    """Create the demo user if demo mode is on. Returns True if it was created."""
    if not settings.DEMO_MODE:
        return False
    if len(settings.DEMO_PASSWORD) < 8:
        print("! DEMO_MODE is on but DEMO_PASSWORD is missing or shorter than 8 characters; skipping demo user")
        return False

    auth_service = AuthService()
    if auth_service.get_user_by_email(settings.DEMO_EMAIL):
        return False

    auth_service.create_user(
        UserCreate(
            email=settings.DEMO_EMAIL,
            password=settings.DEMO_PASSWORD,
            full_name="Demo User",
            role="editor",
        )
    )
    return True
