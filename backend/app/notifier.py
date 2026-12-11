from __future__ import annotations

import asyncio
import json
import logging
import time
from collections import deque
from typing import Any

import httpx

from .db import Database, utc_now_iso

logger = logging.getLogger("flint-sentinel.notifier")

SEVERITY_RANK = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

NTFY_PRIORITY = {
    "low": "2",
    "medium": "3",
    "high": "4",
    "critical": "5",
}

DISCORD_COLOR = {
    "low": 0x38BDF8,
    "medium": 0xF59E0B,
    "high": 0xF97316,
    "critical": 0xEF4444,
}

DEFAULT_NOTIFY_CONFIG: dict[str, Any] = {
    "enabled": False,
    "min_severity": "high",
    "ntfy_url": "",
    "ntfy_token": "",
    "webhook_url": "",
    "pushover_token": "",
    "pushover_user": "",
}


class AlertNotifier:
    """Async push notification dispatcher for ntfy, Discord, Slack, Pushover, and generic webhooks."""

    def __init__(self, db: Database) -> None:
        self.db = db
        self._recent_sends: deque[float] = deque()
        self.last_status: dict[str, Any] = {"last_sent": "", "last_error": ""}

    async def get_raw_config(self) -> dict[str, Any]:
        raw = await self.db.get_meta("notify_config")
        cfg = dict(DEFAULT_NOTIFY_CONFIG)
        if raw:
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, dict):
                    for k in DEFAULT_NOTIFY_CONFIG:
                        if k in parsed:
                            cfg[k] = parsed[k]
            except Exception:
                pass
        if cfg["min_severity"] not in SEVERITY_RANK:
            cfg["min_severity"] = "high"
        cfg["enabled"] = bool(cfg.get("enabled", False))
        return cfg

    async def get_public_config(self) -> dict[str, Any]:
        cfg = await self.get_raw_config()
        return {
            "enabled": cfg["enabled"],
            "min_severity": cfg["min_severity"],
            "ntfy_url": cfg["ntfy_url"],
            "has_ntfy_token": bool(cfg["ntfy_token"]),
            "webhook_url": cfg["webhook_url"],
            "pushover_user": cfg["pushover_user"],
            "has_pushover_token": bool(cfg["pushover_token"]),
            "configured_channels": self._configured_channels(cfg),
            **self.last_status,
        }

    @staticmethod
    def _configured_channels(cfg: dict[str, Any]) -> list[str]:
        channels: list[str] = []
        if (cfg.get("ntfy_url") or "").strip():
            channels.append("ntfy")
        if (cfg.get("webhook_url") or "").strip():
            url = cfg["webhook_url"].lower()
            if "discord.com/api/webhooks" in url or "discordapp.com/api/webhooks" in url:
                channels.append("discord")
            elif "hooks.slack.com/" in url:
                channels.append("slack")
            else:
                channels.append("webhook")
        if (cfg.get("pushover_token") or "").strip() and (cfg.get("pushover_user") or "").strip():
            channels.append("pushover")
        return channels

    async def save_config(
        self,
        *,
        enabled: bool | None = None,
        min_severity: str | None = None,
        ntfy_url: str | None = None,
        ntfy_token: str | None = None,
        clear_ntfy_token: bool = False,
        webhook_url: str | None = None,
        pushover_token: str | None = None,
        clear_pushover_token: bool = False,
        pushover_user: str | None = None,
    ) -> dict[str, Any]:
        cfg = await self.get_raw_config()
        if enabled is not None:
            cfg["enabled"] = bool(enabled)
        if min_severity is not None:
            clean_sev = min_severity.strip().lower()
            if clean_sev not in SEVERITY_RANK:
                raise ValueError("min_severity must be one of: low, medium, high, critical")
            cfg["min_severity"] = clean_sev
        if ntfy_url is not None:
            url = ntfy_url.strip()
            if url and not url.startswith(("http://", "https://")):
                raise ValueError("ntfy_url must start with http:// or https://")
            cfg["ntfy_url"] = url
        if clear_ntfy_token:
            cfg["ntfy_token"] = ""
        elif ntfy_token is not None and ntfy_token.strip():
            cfg["ntfy_token"] = ntfy_token.strip()
        if webhook_url is not None:
            url = webhook_url.strip()
            if url and not url.startswith(("http://", "https://")):
                raise ValueError("webhook_url must start with http:// or https://")
            cfg["webhook_url"] = url
        if clear_pushover_token:
            cfg["pushover_token"] = ""
        elif pushover_token is not None and pushover_token.strip():
            cfg["pushover_token"] = pushover_token.strip()
        if pushover_user is not None:
            cfg["pushover_user"] = pushover_user.strip()

        await self.db.set_meta("notify_config", json.dumps(cfg))
        return await self.get_public_config()

    def _allow_rate_limit(self, max_per_minute: int = 10) -> bool:
        now = time.monotonic()
        while self._recent_sends and now - self._recent_sends[0] > 60.0:
            self._recent_sends.popleft()
        if len(self._recent_sends) >= max_per_minute:
            return False
        self._recent_sends.append(now)
        return True

    async def dispatch_alert(self, alert: dict[str, Any], *, force: bool = False) -> dict[str, Any]:
        """Send an alert to all configured channels (respecting enabled/min_severity/rate-limit unless force=True)."""
        cfg = await self.get_raw_config()
        if not force:
            if not cfg.get("enabled"):
                return {"ok": True, "skipped": "disabled", "results": []}
            sev = (alert.get("severity") or "low").lower()
            if SEVERITY_RANK.get(sev, 1) < SEVERITY_RANK.get(cfg["min_severity"], 3):
                return {"ok": True, "skipped": "below_threshold", "results": []}
            if not self._allow_rate_limit():
                return {"ok": True, "skipped": "rate_limited", "results": []}

        channels = self._configured_channels(cfg)
        if not channels:
            return {"ok": False, "error": "No notification channels configured", "results": []}

        sev = (alert.get("severity") or "high").lower()
        title = str(alert.get("title") or "Flint Sentinel Alert")
        details = str(alert.get("details") or "")
        category = str(alert.get("category") or "security")
        src_ip = str(alert.get("src_ip") or "")
        ts = str(alert.get("ts") or utc_now_iso())

        body_lines = [details] if details else []
        meta = [f"Severity: {sev.upper()}", f"Category: {category}"]
        if src_ip:
            meta.append(f"Source: {src_ip}")
        body_lines.append(" | ".join(meta))
        plain_body = "\n".join(body_lines)

        results: list[dict[str, Any]] = []
        async with httpx.AsyncClient(
            timeout=10.0,
            follow_redirects=True,
            headers={"User-Agent": "Flint-Sentinel/0.3"},
        ) as client:
            if cfg.get("ntfy_url"):
                results.append(
                    await self._send_ntfy(
                        client,
                        url=cfg["ntfy_url"],
                        token=cfg.get("ntfy_token") or "",
                        title=f"[{sev.upper()}] {title}",
                        body=plain_body,
                        severity=sev,
                    )
                )
            if cfg.get("webhook_url"):
                results.append(
                    await self._send_webhook(
                        client,
                        url=cfg["webhook_url"],
                        title=title,
                        details=details,
                        severity=sev,
                        category=category,
                        src_ip=src_ip,
                        ts=ts,
                    )
                )
            if cfg.get("pushover_token") and cfg.get("pushover_user"):
                results.append(
                    await self._send_pushover(
                        client,
                        token=cfg["pushover_token"],
                        user=cfg["pushover_user"],
                        title=f"Flint Sentinel [{sev.upper()}]: {title}",
                        message=plain_body,
                        severity=sev,
                    )
                )

        any_ok = any(r.get("ok") for r in results)
        errors = [f"{r['channel']}: {r['error']}" for r in results if not r.get("ok")]
        if any_ok:
            self.last_status["last_sent"] = utc_now_iso()
        self.last_status["last_error"] = "; ".join(errors)
        return {"ok": any_ok and not errors, "results": results, "error": "; ".join(errors)}

    def schedule_alert(self, alert: dict[str, Any]) -> None:
        """Fire-and-forget async notification from alert creation."""
        try:
            loop = asyncio.get_running_loop()
            loop.create_task(self._safe_dispatch(alert))
        except RuntimeError:
            pass

    async def _safe_dispatch(self, alert: dict[str, Any]) -> None:
        try:
            await self.dispatch_alert(alert, force=False)
        except Exception as exc:
            logger.warning("Alert notification dispatch error: %s", exc)

    async def _send_ntfy(
        self,
        client: httpx.AsyncClient,
        *,
        url: str,
        token: str,
        title: str,
        body: str,
        severity: str,
    ) -> dict[str, Any]:
        headers = {
            "Title": title[:200],
            "Priority": NTFY_PRIORITY.get(severity, "3"),
            "Tags": "rotating_light" if severity in ("critical", "high") else "shield",
        }
        if token:
            headers["Authorization"] = f"Bearer {token}"
        try:
            resp = await client.post(url, content=body.encode("utf-8"), headers=headers)
            resp.raise_for_status()
            return {"channel": "ntfy", "ok": True}
        except Exception as exc:
            return {"channel": "ntfy", "ok": False, "error": str(exc)}

    async def _send_webhook(
        self,
        client: httpx.AsyncClient,
        *,
        url: str,
        title: str,
        details: str,
        severity: str,
        category: str,
        src_ip: str,
        ts: str,
    ) -> dict[str, Any]:
        low = url.lower()
        if "discord.com/api/webhooks" in low or "discordapp.com/api/webhooks" in low:
            channel = "discord"
            payload: dict[str, Any] = {
                "username": "Flint Sentinel",
                "embeds": [
                    {
                        "title": f"[{severity.upper()}] {title}",
                        "description": details or "Security alert triggered on Flint 3.",
                        "color": DISCORD_COLOR.get(severity, 0x38BDF8),
                        "fields": [
                            {"name": "Category", "value": category, "inline": True},
                            {"name": "Source IP", "value": src_ip or "—", "inline": True},
                        ],
                        "timestamp": ts,
                    }
                ],
            }
        elif "hooks.slack.com/" in low:
            channel = "slack"
            payload = {
                "text": f"*Flint Sentinel [{severity.upper()}]* — {title}\n{details}\n_Category: {category} | Source: {src_ip or '—'}_"
            }
        else:
            channel = "webhook"
            payload = {
                "source": "flint-sentinel",
                "severity": severity,
                "category": category,
                "title": title,
                "details": details,
                "src_ip": src_ip,
                "ts": ts,
            }
        try:
            resp = await client.post(url, json=payload)
            resp.raise_for_status()
            return {"channel": channel, "ok": True}
        except Exception as exc:
            return {"channel": channel, "ok": False, "error": str(exc)}

    async def _send_pushover(
        self,
        client: httpx.AsyncClient,
        *,
        token: str,
        user: str,
        title: str,
        message: str,
        severity: str,
    ) -> dict[str, Any]:
        prio = 1 if severity == "critical" else 0
        try:
            resp = await client.post(
                "https://api.pushover.net/1/messages.json",
                data={
                    "token": token,
                    "user": user,
                    "title": title[:250],
                    "message": message[:1024],
                    "priority": str(prio),
                },
            )
            resp.raise_for_status()
            return {"channel": "pushover", "ok": True}
        except Exception as exc:
            return {"channel": "pushover", "ok": False, "error": str(exc)}
