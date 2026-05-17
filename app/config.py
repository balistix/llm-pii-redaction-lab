from cryptography.fernet import Fernet
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    mapping_ttl_seconds: int = 900
    audit_hmac_secret: str = "dev-only-change-me"
    encryption_key: str = ""

    model_config = SettingsConfigDict(env_prefix="PII_")

    def model_post_init(self, __context: object) -> None:
        if not self.encryption_key:
            self.encryption_key = Fernet.generate_key().decode("utf-8")

    def get_encryption_key(self) -> bytes:
        return self.encryption_key.encode("utf-8")


settings = Settings()
