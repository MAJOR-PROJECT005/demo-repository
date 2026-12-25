import os
from dotenv import load_dotenv

load_dotenv()

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

class Config:
    SECRET_KEY = os.getenv("FLASK_SECRET_KEY", "dev-secret-change-me")
    DATABASE = os.path.join(BASE_DIR, os.getenv("DATABASE_PATH", "soc_assistant.db"))
    UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
    PCAP_FOLDER = os.path.join(BASE_DIR, "uploads", "pcaps")
    MAX_CONTENT_LENGTH = 32 * 1024 * 1024  # 32 MB

    VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")

    # Optional AI layer (OpenAI-compatible). Empty key => rule-based fallback.
    AI_ENABLED = os.getenv("AI_ENABLED", "1").lower() not in ("0", "false", "no", "off")
    AI_API_KEY = os.getenv("AI_API_KEY", "") or os.getenv("OPENAI_API_KEY", "")
    AI_BASE_URL = os.getenv("AI_BASE_URL", "https://api.openai.com/v1").rstrip("/")
    AI_MODEL = os.getenv("AI_MODEL", "gpt-4o-mini")
    AI_TIMEOUT = float(os.getenv("AI_TIMEOUT", "20") or 20)

    # Gmail OAuth2
    GMAIL_CLIENT_ID = os.getenv("GMAIL_CLIENT_ID", "")
    GMAIL_CLIENT_SECRET = os.getenv("GMAIL_CLIENT_SECRET", "")
    GMAIL_REDIRECT_URI = os.getenv("GMAIL_REDIRECT_URI", "http://localhost:5000/api/gmail/callback")

    @classmethod
    def ensure_dirs(cls):
        os.makedirs(cls.UPLOAD_FOLDER, exist_ok=True)
        os.makedirs(cls.PCAP_FOLDER, exist_ok=True)
