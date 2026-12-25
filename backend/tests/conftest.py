import os
from cryptography.fernet import Fernet


os.environ.setdefault("DEMO_MODE", "true")
os.environ.setdefault("JWT_SECRET", "test-only-jwt-secret-with-enough-length")
os.environ.setdefault("MAIL_TOKEN_ENCRYPTION_KEY", Fernet.generate_key().decode())
