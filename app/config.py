"""Runtime configuration. Secrets and target authorization stay outside git."""
import os
import secrets


class Config:
    SECRET_KEY = os.environ.get("CYBERHYGIENE_SECRET_KEY") or secrets.token_hex(32)
    ALLOWED_ORIGINS = os.environ.get("CYBERHYGIENE_ALLOWED_ORIGINS", "")
    MAX_CONTENT_LENGTH = 8 * 1024
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Strict"
    TRUSTED_HOSTS = ["localhost", "127.0.0.1"]
    DEBUG = False
    TESTING = False
