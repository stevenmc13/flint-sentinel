from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=Path(__file__).resolve().parents[2] / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    router_host: str = "192.168.8.1"
    router_ssh_port: int = 22
    router_ssh_user: str = "root"
    router_ssh_key_path: str = "~/.ssh/flint3_sentinel_ed25519"

    adguard_url: str = "http://192.168.8.1:3000"
    adguard_username: str = ""
    adguard_password: str = ""

    syslog_bind_host: str = "0.0.0.0"
    syslog_port: int = 5514

    app_host: str = "127.0.0.1"
    app_port: int = 8080
    database_path: str = "data/sentinel.db"

    syslog_retention_days: int = 7
    dns_retention_days: int = 14
    alerts_retention_days: int = 30

    # Optional Dashboard Login (leave auth_password empty to keep local no-login mode)
    auth_username: str = "admin"
    auth_password: str = ""
    auth_session_hours: int = 168

    # Optional HTTPS / TLS (used by scripts/run.sh and scripts/install_service.sh)
    ssl_enabled: bool = False
    ssl_certfile: str = "data/certs/sentinel.crt"
    ssl_keyfile: str = "data/certs/sentinel.key"

    @property
    def resolved_ssh_key_path(self) -> Path:
        return Path(self.router_ssh_key_path).expanduser()


settings = Settings()
