import hashlib
import hmac

from cryptography.fernet import Fernet


def hmac_original(value: str, *, secret: str, salt: str) -> str:
    key = f"{secret}:{salt}".encode("utf-8")
    return hmac.new(key, value.encode("utf-8"), hashlib.sha256).hexdigest()


def constant_time_equal(left: str, right: str) -> bool:
    return hmac.compare_digest(left, right)


def encrypt_value(value: str, key: bytes) -> str:
    return Fernet(key).encrypt(value.encode("utf-8")).decode("utf-8")


def decrypt_value(ciphertext: str, key: bytes) -> str:
    return Fernet(key).decrypt(ciphertext.encode("utf-8")).decode("utf-8")
