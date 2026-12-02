"""Base64 and URL encoding helpers."""

import base64
import binascii
import urllib.parse


def is_base64(value: str) -> bool:
    """Return True if ``value`` is non-empty, strictly valid Base64."""
    if not value or not isinstance(value, str):
        return False
    try:
        base64.b64decode(value.strip(), validate=True)
    except (binascii.Error, ValueError):
        return False
    return True


def decode_base64(value: str) -> bytes:
    """Decode a Base64 string, raising ``ValueError`` on malformed input."""
    try:
        return base64.b64decode(value.strip(), validate=True)
    except (binascii.Error, ValueError) as e:
        raise ValueError(f"Invalid Base64 encoding: {e}") from e


def encode_base64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def url_encode(value: str) -> str:
    """URL-encode a string for use as a query parameter value."""
    return urllib.parse.quote_plus(value)


def url_decode(value: str) -> str:
    """Decode %XX escapes, leaving a literal ``+`` untouched.

    Works for both URL-encoded and raw Base64. Spaces are mapped back to ``+``
    because some tools turn ``+`` into a space when copying from a URL, and
    Base64 never contains spaces.
    """
    return urllib.parse.unquote(value).replace(" ", "+")
