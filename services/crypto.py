__all__ = [
    "decrypt_sensitive_text",
    "encrypt_sensitive_text",
    "mask_bank_account_number",
    "mask_card_number",
]

# import modules
import base64
import os
import re
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from strelka.exceptions import ServiceUnavailableError

_ENC_PREFIX = "v1:"
_NONCE_SIZE = 12


def _load_encryption_key() -> bytes:
    raw = os.getenv("DATA_ENCRYPTION_KEY", "").strip()
    if not raw:
        raise ServiceUnavailableError(
            "DATA_ENCRYPTION_KEY is not configured in environment variables.",
            code="ENCRYPTION_KEY_MISSING",
        )

    # Support 64-char hex or base64/base64url encoding of 32 bytes
    if re.fullmatch(r"[0-9a-fA-F]{64}", raw):
        return bytes.fromhex(raw)

    padded = raw + ("=" * ((4 - len(raw) % 4) % 4))
    for decoder in (base64.urlsafe_b64decode, base64.b64decode):
        try:
            key = decoder(padded)
            if len(key) == 32:
                return key
        except Exception:
            continue

    raise ServiceUnavailableError(
        "DATA_ENCRYPTION_KEY must decode to exactly 32 bytes (64 hex chars or base64).",
        code="ENCRYPTION_KEY_INVALID",
    )


def encrypt_sensitive_text(plaintext: str) -> str:
    value = plaintext.strip()
    if not value:
        return ""
    key = _load_encryption_key()
    nonce = os.urandom(_NONCE_SIZE)
    ciphertext = AESGCM(key).encrypt(nonce, value.encode("utf-8"), None)
    encoded = base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")
    return f"{_ENC_PREFIX}{encoded}"


def decrypt_sensitive_text(token: str) -> str:
    if not token or not token.startswith(_ENC_PREFIX):
        raise ServiceUnavailableError(
            "Stored encrypted value has an unsupported format.",
            code="DECRYPTION_FAILED",
        )
    key = _load_encryption_key()
    try:
        blob = base64.urlsafe_b64decode(token[len(_ENC_PREFIX):].encode("ascii"))
        if len(blob) <= _NONCE_SIZE:
            raise ValueError("encrypted payload too short")
        nonce = blob[:_NONCE_SIZE]
        ciphertext = blob[_NONCE_SIZE:]
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, None)
        return plaintext.decode("utf-8")
    except Exception as exc:
        raise ServiceUnavailableError(
            "Failed to decrypt sensitive data. Verify DATA_ENCRYPTION_KEY.",
            code="DECRYPTION_FAILED",
        ) from exc


def mask_bank_account_number(raw: str) -> str:
    digits = re.sub(r"[^0-9]", "", raw)
    if len(digits) <= 4:
        return "*" * max(4, len(digits))
    tail = digits[-4:]
    head = digits[:3] if len(digits) >= 8 else digits[:2]
    return f"{head}-****-{tail}"


def mask_card_number(raw: str) -> str:
    digits = re.sub(r"[^0-9]", "", raw)
    if len(digits) < 4:
        return "****-****-****-****"
    return f"****-****-****-{digits[-4:]}"
