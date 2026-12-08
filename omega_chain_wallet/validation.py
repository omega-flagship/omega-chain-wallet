"""Validation shared by wallet and network metadata."""
import re
import unicodedata


class WalletError(ValueError):
    """A message safe to pass to the caller."""


class WalletPartlyChanged(WalletError):
    """Refused, but part of the request was saved: the caller must refresh before the next edit."""


class WalletChanged(WalletError):
    """The caller viewed an older wallet snapshot."""


def _name(value):
    if not isinstance(value, str) or len(value) > 80 or any(
        unicodedata.category(char) in {"Cc", "Cs", "Zl", "Zp"} for char in value
    ):
        raise WalletError("Use a single-line name of up to 80 characters without control characters.")
    if re.search(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])", value):
        raise WalletError("Choose a display name without private key material.")
    return value.strip()
