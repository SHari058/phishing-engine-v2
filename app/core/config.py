from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_name: str = "Hybrid Phishing Detection Engine"
    app_env: str = "development"
    database_url: str = "sqlite+aiosqlite:///./phishing_engine.db"
    redis_url: str = "redis://localhost:6379/0"

    google_safe_browsing_api_key: str = ""
    urlhaus_auth_key: str = ""
    virustotal_api_key: str = ""
    urlscan_api_key: str = ""

    enable_playwright_inspection: bool = True
    request_timeout_seconds: float = 5.0
    max_redirects: int = 5
    max_page_load_ms: int = 8000
    rate_limit_requests_per_minute: int = 60
    cors_origins: str = "*"
    model_path: str = "models/phishing_best_v1.joblib"


settings = Settings()
