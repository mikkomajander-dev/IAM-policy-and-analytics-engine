from __future__ import annotations

from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_name: str = "IAM Policy & Analytics Engine"
    debug: bool = False

    # Persistence (SQLite by default for zero-config local workbench; set postgresql+psycopg://... for prod)
    database_url: str = "sqlite:///./data/iam_engine.db"
    data_dir: str = "./data"

    # Optional local JWT Auth (disabled by default for single-user local workbench mode)
    auth_enabled: bool = False
    auth_secret: str = "change-me-in-production-iam-workbench-secret"
    auth_token_expire_minutes: int = 720
    default_admin_username: str = "admin"
    default_admin_password: str = "admin123"

    # Pluggable LLM Gateway (defaults to 'none' -> deterministic zero-key heuristic fallback)
    llm_provider: str = "none"  # none | openai | anthropic | gemini | ollama | openai_compatible
    llm_model: str = ""
    llm_base_url: str = ""
    llm_api_key: str = ""
    llm_timeout_seconds: int = 45

    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173,http://localhost:3000"

    @property
    def data_path(self) -> Path:
        p = Path(self.data_dir)
        p.mkdir(parents=True, exist_ok=True)
        return p

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


settings = Settings()
