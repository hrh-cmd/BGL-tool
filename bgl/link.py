"""UI-independent operations behind the BGL app's buttons."""

import json
from urllib.parse import urlparse

from bgl.crypto import EncodingError, decrypt, encrypt
from bgl.encoding import decode_base64, is_base64

BASE_URL = "https://www.trustpilot.com/evaluate-bgl/"
AES_KEY_SIZES = (16, 24, 32)

DEFAULT_PAYLOAD = {
    "email": "",
    "name": "",
    "ref": "",
    "skus": ["sku1", "sku2", "sku3"],
    "tags": ["tag1", "tag2", "tag3"],
}


class ValidationError(ValueError):
    """User input is missing or malformed."""


def _check_keys(enc_key: str, auth_key: str) -> None:
    if not is_base64(enc_key):
        raise ValidationError("Encryption Key must be valid Base64.")
    if not is_base64(auth_key):
        raise ValidationError("Authentication Key must be valid Base64.")
    if len(decode_base64(enc_key)) not in AES_KEY_SIZES:
        raise ValidationError("Encryption Key must decode to 16, 24 or 32 bytes.")


def create_link(enc_key: str, auth_key: str, domain: str, payload: str) -> tuple[str, str]:
    """Validate inputs and build a BGL link.

    Returns ``(link, encrypted_payload)``.
    """
    enc_key, auth_key, domain, payload = (s.strip() for s in (enc_key, auth_key, domain, payload))
    if not all((enc_key, auth_key, domain, payload)):
        raise ValidationError("All encryption fields must be filled.")
    _check_keys(enc_key, auth_key)
    try:
        json.loads(payload)
    except json.JSONDecodeError as e:
        raise ValidationError(f"Payload is not valid JSON: {e}") from e

    encrypted = encrypt(payload.encode("utf-8"), enc_key, auth_key)
    return f"{BASE_URL}{domain}?p={encrypted}", encrypted


def extract_payload(value: str) -> str:
    """Accept a bare payload or a full BGL link and return the ``p`` value
    (still URL-encoded, so ``+`` survives)."""
    value = value.strip()
    if not value.startswith(("http://", "https://")):
        return value
    # Split manually rather than parse_qs, which would turn "+" into a space.
    for part in urlparse(value).query.split("&"):
        name, _, raw = part.partition("=")
        if name == "p" and raw:
            return raw
    raise EncodingError("The link has no 'p' query parameter.")


def decrypt_payload(encrypted: str, enc_key: str, auth_key: str) -> str:
    """Decrypt a payload (or full link) and return pretty-printed JSON.

    Raises ``ValidationError`` or a ``bgl.crypto.DecryptionError`` subclass.
    """
    encrypted, enc_key, auth_key = (s.strip() for s in (encrypted, enc_key, auth_key))
    if not all((encrypted, enc_key, auth_key)):
        raise ValidationError("Encrypted payload and both keys are required for decryption.")
    _check_keys(enc_key, auth_key)

    plaintext = decrypt(extract_payload(encrypted), enc_key, auth_key)
    return json.dumps(json.loads(plaintext), indent=2, ensure_ascii=False)
