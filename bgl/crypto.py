"""BGL payload encryption: AES-CBC + HMAC-SHA256 (encrypt-then-MAC).

Wire format (before Base64 + URL encoding): ``IV (16) | ciphertext | HMAC (32)``,
where the HMAC is computed over ``IV | ciphertext``.
"""

import hashlib
import hmac
import json

from Crypto.Cipher import AES
from Crypto.Util import Padding

from bgl.encoding import decode_base64, encode_base64, url_decode, url_encode

BLOCK_SIZE = 16
MAC_SIZE = 32


class DecryptionError(Exception):
    """Base class for all decryption failures."""


class EncodingError(DecryptionError):
    """The input or keys are not valid URL/Base64 encoding."""


class IntegrityError(DecryptionError):
    """The message failed HMAC verification."""


class PaddingError(DecryptionError):
    """The decrypted data has invalid PKCS#7 padding."""


class JSONFormatError(DecryptionError):
    """The decrypted message is not valid UTF-8 JSON."""


def _mac(hash_key: bytes, data: bytes) -> bytes:
    return hmac.new(hash_key, data, digestmod=hashlib.sha256).digest()


def encrypt(msg: bytes, encrypt_key_b64: str, hash_key_b64: str) -> str:
    """Encrypt and authenticate ``msg``.

    Returns the URL-encoded Base64 string of ``IV | ciphertext | HMAC``.
    """
    encrypt_key = decode_base64(encrypt_key_b64)
    hash_key = decode_base64(hash_key_b64)

    cipher = AES.new(encrypt_key, AES.MODE_CBC)
    ciphertext = cipher.encrypt(Padding.pad(msg, BLOCK_SIZE, style="pkcs7"))
    signed = cipher.iv + ciphertext
    return url_encode(encode_base64(signed + _mac(hash_key, signed)))


def decrypt(encrypted_msg: str, encrypt_key_b64: str, hash_key_b64: str) -> bytes:
    """Verify and decrypt a BGL payload, ensuring the result is valid JSON.

    Accepts either the URL-encoded or raw Base64 payload.

    Raises:
        EncodingError, IntegrityError, PaddingError, JSONFormatError
    """
    try:
        encrypt_key = decode_base64(encrypt_key_b64)
        hash_key = decode_base64(hash_key_b64)
    except ValueError as e:
        raise EncodingError(f"Invalid Base64 encoding for keys: {e}") from e

    try:
        data = decode_base64(url_decode(encrypted_msg))
    except ValueError as e:
        raise EncodingError(f"Invalid encoding for message: {e}") from e

    if len(data) < BLOCK_SIZE * 2 + MAC_SIZE:
        raise IntegrityError("Message is too short to be valid.")

    signed, msg_mac = data[:-MAC_SIZE], data[-MAC_SIZE:]
    if not hmac.compare_digest(msg_mac, _mac(hash_key, signed)):
        raise IntegrityError(
            "Message integrity verification failed. "
            "Ensure the authentication key matches."
        )

    iv, ciphertext = signed[:BLOCK_SIZE], signed[BLOCK_SIZE:]
    try:
        cipher = AES.new(encrypt_key, AES.MODE_CBC, iv)
        plaintext = Padding.unpad(cipher.decrypt(ciphertext), BLOCK_SIZE, style="pkcs7")
    except ValueError as e:
        raise PaddingError(
            f"Decryption failed: {e}. "
            "The encryption key may be incorrect or the data corrupted."
        ) from e

    try:
        json.loads(plaintext.decode("utf-8"))
    except UnicodeDecodeError as e:
        raise JSONFormatError(f"Decrypted payload is not valid UTF-8 text: {e}") from e
    except json.JSONDecodeError as e:
        raise JSONFormatError(f"Decrypted payload is not valid JSON: {e}") from e

    return plaintext
