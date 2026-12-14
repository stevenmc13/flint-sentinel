from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time

from .config import settings
from .db import Database

SESSION_COOKIE_NAME = "flint_sentinel_session"


class SessionAuthManager:
    """Opt-in HMAC-SHA256 signed HttpOnly cookie authentication (active only when AUTH_PASSWORD is set)."""

    def __init__(self, db: Database) -> None:
        self.db = db
        self._secret: str = ""

    @property
    def enabled(self) -> bool:
        return bool((settings.auth_password or "").strip())

    async def _get_secret(self) -> str:
        if self._secret:
            return self._secret
        existing = await self.db.get_meta("auth_signing_secret")
        if existing and len(existing) >= 32:
            self._secret = existing
            return self._secret
        generated = secrets.token_hex(32)
        await self.db.set_meta("auth_signing_secret", generated)
        self._secret = generated
        return self._secret

    def verify_credentials(self, username: str, password: str) -> bool:
        if not self.enabled:
            return True
        expected_user = (settings.auth_username or "admin").strip().lower()
        expected_pass = settings.auth_password
        user_ok = hmac.compare_digest((username or "").strip().lower().encode("utf-8"), expected_user.encode("utf-8"))
        pass_ok = hmac.compare_digest((password or "").encode("utf-8"), expected_pass.encode("utf-8"))
        return user_ok and pass_ok

    async def issue_token(self, username: str) -> str:
        secret = await self._get_secret()
        ttl = max(1, int(settings.auth_session_hours or 168)) * 3600
        payload = {"u": username, "exp": int(time.time()) + ttl}
        body = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8")).decode("ascii")
        sig = hmac.new(secret.encode("utf-8"), body.encode("ascii"), hashlib.sha256).hexdigest()
        return f"{body}.{sig}"

    async def verify_token(self, token: str | None) -> str | None:
        if not token or "." not in token:
            return None
        body, sig = token.split(".", 1)
        secret = await self._get_secret()
        expected_sig = hmac.new(secret.encode("utf-8"), body.encode("ascii"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig.encode("ascii"), expected_sig.encode("ascii")):
            return None
        try:
            padded = body + "=" * ((4 - len(body) % 4) % 4)
            data = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
            if int(data.get("exp") or 0) < int(time.time()):
                return None
            return str(data.get("u") or "")
        except Exception:
            return None
