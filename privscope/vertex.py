"""Vertex generateContent REST transport. No application credentials in browser."""
from __future__ import annotations
import asyncio
import os
import re
import time
import httpx

class ProviderError(Exception):
    def __init__(self, code: str, retryable: bool = False):
        super().__init__(code)
        self.code, self.retryable = code, retryable

class VertexClient:
    def __init__(self, project: str | None = None, model: str | None = None, location: str | None = None,
                 client: httpx.AsyncClient | None = None):
        self.project = project or os.getenv("GOOGLE_CLOUD_PROJECT", "")
        self.model = model or os.getenv("VERTEX_MODEL", "gemini-3.5-flash")
        self.location = location or os.getenv("GOOGLE_CLOUD_LOCATION", "global")
        if self.project and not re.fullmatch(r"[a-z][a-z0-9-]{4,61}[a-z0-9]", self.project):
            raise ValueError("Invalid Google Cloud project ID")
        if not re.fullmatch(r"[a-z0-9][a-z0-9.-]+", self.model) or not re.fullmatch(r"[a-z0-9-]+", self.location):
            raise ValueError("Invalid Vertex model or location")
        self.client = client or httpx.AsyncClient(timeout=httpx.Timeout(22.0, connect=5), trust_env=False)
        self.owns_client = client is None
        self._cached_token = ""
        self._expires = 0.0
        self._token_lock = asyncio.Lock()

    @property
    def configured(self):
        return bool(self.project)

    async def close(self):
        if self.owns_client:
            await self.client.aclose()

    async def token(self):
        # Intended for explicitly authorized local tests; Cloud Run uses metadata.
        override = os.getenv("VERTEX_ACCESS_TOKEN")
        if override:
            return override
        async with self._token_lock:
            if self._cached_token and time.monotonic() < self._expires:
                return self._cached_token
            try:
                r = await self.client.get("http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token",
                                          headers={"Metadata-Flavor":"Google"}, timeout=4)
                r.raise_for_status()
                data = r.json()
                token = data["access_token"]
                if not isinstance(token, str) or not token:
                    raise ValueError("invalid token")
                ttl = int(data["expires_in"])
            except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
                raise ProviderError("credential_unavailable") from exc
            self._cached_token = token
            self._expires = time.monotonic() + max(0, ttl-60)
            return token

    async def generate(self, body: dict):
        if not self.configured:
            raise ProviderError("vertex_not_configured")
        host = "aiplatform.googleapis.com" if self.location == "global" else f"{self.location}-aiplatform.googleapis.com"
        url = f"https://{host}/v1/projects/{self.project}/locations/{self.location}/publishers/google/models/{self.model}:generateContent"
        token = await self.token()
        try:
            response = await self.client.post(url, json=body, headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
        except (httpx.ConnectError, httpx.TimeoutException, httpx.RemoteProtocolError) as exc:
            raise ProviderError("provider_network", retryable=True) from exc
        if response.status_code != 200:
            codes = {400:"provider_rejected_request",401:"provider_auth",403:"provider_permission",404:"model_unavailable",429:"provider_rate_limit"}
            raise ProviderError(codes.get(response.status_code,"provider_unavailable"),
                                retryable=response.status_code in {429, 500, 502, 503, 504})
        try:
            out = response.json()
            if not isinstance(out, dict): raise ValueError
            return out
        except ValueError as exc:
            raise ProviderError("invalid_provider_response") from exc
