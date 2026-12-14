"""Explicitly registered notification providers."""

from core.notifications.providers import email

PROVIDERS = {"email": email}


def get(provider_id):
    try:
        return PROVIDERS[provider_id]
    except KeyError as exc:
        raise ValueError("Notification provider is not available.") from exc
