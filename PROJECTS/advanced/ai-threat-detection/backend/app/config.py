"""
©AngelaMos | 2026
config.py

Pydantic-settings application configuration loaded from
environment variables and .env file

Defines the Settings model with defaults for: server
(host 0.0.0.0, port 8000, log_level), who may use the API
(api_key, and in allowed_origins the addresses of the
dashboard that it cannot recognize by itself, whose names it
answers to as well), database
(postgresql+asyncpg URL), Redis URL, GeoIP databases (the
path at which geoipupdate keeps MaxMind's city database, and
the directory for the ones the backend downloads from DB-IP),
nginx log path, pipeline queue sizes (raw 1000, parsed 500,
feature 200, alert 100), inference batch size (32), and ML
configuration (model_dir, ensemble weights for
autoencoder/random-forest/isolation-forest at
0.40/0.40/0.20 with model_validator enforcing sum-to-1.0,
ae_threshold_percentile 99.5, training_threads 4, because more
of them only wait for each other with models this small,
MLflow tracking URI in mlruns, where MLflow also puts the
files of the runs).
Variables in .env that belong to other containers are
ignored. Exports a module-level singleton settings instance

Connects to:
  factory.py         - consumed in lifespan and create_app,
                        which hand queue sizes, batch size, log
                        path, model_dir, ensemble weights, and
                        the GeoIP paths on to core/
  cli/main.py        - server host/port
  api/deps.py        - api_key, host, allowed_origins
  core/redis_manager - redis_url
  ml/orchestrator    - threshold percentile, ensemble
                        weights, threads, MLflow tracking URI
"""

from typing import Self

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """
    Application configuration loaded from environment variables
    """

    model_config = SettingsConfigDict(
        env_file = ".env",
        env_file_encoding = "utf-8",
        case_sensitive = False,
        extra = "ignore",
    )

    app_name: str = "AngelusVigil"
    host: str = "0.0.0.0"
    port: int = 8000
    api_key: str = ""
    allowed_origins: str = ""
    log_level: str = "INFO"

    database_url: str = "postgresql+asyncpg://vigil:changeme@localhost:5432/angelusvigil"

    redis_url: str = "redis://localhost:6379"

    geoip_db_path: str = "/usr/share/GeoIP/GeoLite2-City.mmdb"
    geoip_download_dir: str = "data/geoip"

    nginx_log_path: str = "/var/log/nginx/access.log"

    raw_queue_size: int = 1000
    parsed_queue_size: int = 500
    feature_queue_size: int = 200
    alert_queue_size: int = 100
    batch_size: int = 32

    model_dir: str = "data/models"
    ensemble_weight_ae: float = 0.40
    ensemble_weight_rf: float = 0.40
    ensemble_weight_if: float = 0.20
    ae_threshold_percentile: float = 99.5
    training_threads: int = Field(default = 4, ge = 1)
    mlflow_tracking_uri: str = "sqlite:///mlruns/mlflow.db"

    @property
    def ensemble_weights(self) -> dict[str, float]:
        """
        Weight of each model, keyed like the scores it applies to
        """
        return {
            "ae": self.ensemble_weight_ae,
            "rf": self.ensemble_weight_rf,
            "if": self.ensemble_weight_if,
        }

    @model_validator(mode = "after")
    def _check_ensemble_weights(self) -> Self:
        """
        Validate that ensemble weights sum to 1.0
        """
        total = sum(self.ensemble_weights.values())
        if abs(total - 1.0) > 1e-6:
            raise ValueError(f"Ensemble weights must sum to 1.0, got {total:.6f}")
        return self


settings = Settings()
