import os
from dotenv import load_dotenv

load_dotenv()


class Config:
    # -- server
    HOST = os.getenv("SERVER_HOST", "0.0.0.0")
    PORT = int(os.getenv("SERVER_PORT", 5000))
    DEBUG = os.getenv("DEBUG", "false").lower() == "true"

    # -- encryption
    AES_KEY = os.getenv("AES_KEY")  # 32-byte hex string
    AES_IV = os.getenv("AES_IV")    # 16-byte hex string

    # -- database
    DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///keys.db")

    # -- discord
    BOT_TOKEN = os.getenv("DISCORD_BOT_TOKEN")
    GUILD_ID = int(os.getenv("DISCORD_GUILD_ID", 0))
    OWNER_IDS = [
        int(uid.strip()) for uid in os.getenv("OWNER_IDS", "").split(",")
        if uid.strip().isdigit()
    ]

    # -- keys
    KEY_LENGTH = 24
    KEY_PREFIX = "SL"
    TOKEN_EXPIRY_HOURS = int(os.getenv("TOKEN_EXPIRY_HOURS", 24))

    # -- rate limiting
    RATE_LIMIT_WINDOW = 60       # seconds
    RATE_LIMIT_MAX_REQUESTS = 10 # per window

    # -- loader
    API_BASE_URL = os.getenv("API_BASE_URL", "http://localhost:5000")
    SCRIPT_DELIVERY_URL = os.getenv("SCRIPT_DELIVERY_URL", "")

    @classmethod
    def validate(cls, require_bot=False):
        missing = []
        if not cls.AES_KEY:
            missing.append("AES_KEY")
        if not cls.AES_IV:
            missing.append("AES_IV")
        if require_bot and not cls.BOT_TOKEN:
            missing.append("DISCORD_BOT_TOKEN")
        if require_bot and not cls.OWNER_IDS:
            missing.append("OWNER_IDS")
        if missing:
            raise EnvironmentError(f"Missing required env vars: {', '.join(missing)}")
        if len(bytes.fromhex(cls.AES_KEY)) != 32:
            raise ValueError("AES_KEY must be exactly 32 bytes (64 hex chars)")
        if len(bytes.fromhex(cls.AES_IV)) != 16:
            raise ValueError("AES_IV must be exactly 16 bytes (32 hex chars)")
