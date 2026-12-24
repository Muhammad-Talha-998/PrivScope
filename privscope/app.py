"""Cloud Run/FastAPI server. Raw document contents are never accepted by the API."""
from __future__ import annotations
import asyncio
import hmac
import json
import logging
import os
import time
from collections import OrderedDict
from contextlib import asynccontextmanager
from pathlib import Path
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import ValidationError

from .agent import AgentRunner, Budget, deterministic_report
from .models import ExposureRequest
from .policy import analyze
from .vertex import VertexClient

LOG=logging.getLogger("privscope")
ROOT=Path(__file__).parent/"static"
MAX_BODY=96*1024

def env_int(key,default,low,high):
    value=int(os.getenv(key,str(default)))
    if not low<=value<=high: raise ValueError(f"Invalid {key}")
    return value

def flag(key,default=False):
    return os.getenv(key,"1" if default else "0").lower() in {"1","true","yes"}

class RateLimiter:
    def __init__(self,limit=8,window=60,slots=1024):
        self.limit=limit; self.window=window; self.slots=slots; self.entries=OrderedDict(); self.lock=asyncio.Lock()
    async def allow(self,key):
        now=time.monotonic()
        async with self.lock:
            while self.entries and now-next(iter(self.entries.values()))[0]>=self.window:
                self.entries.popitem(last=False)
            if key not in self.entries and len(self.entries)>=self.slots:
                # Reject instead of evicting active limits under key churn.
                return False
            start,count=self.entries.get(key,(now,0))
            if now-start>=self.window: start,count=now,0
            if count>=self.limit: return False
            self.entries[key]=(start,count+1)
            return True

def duplicate_free(pairs):
    out={}
    for k,v in pairs:
        if k in out: raise ValueError("duplicate field")
        out[k]=v
    return out

def reject_constant(_): raise ValueError("non-finite JSON")

def error(status,code,message):
    return JSONResponse({"error":{"code":code,"message":message}},status_code=status)

def create_app(provider_override=None):
    enable_ai=flag("ENABLE_AI")
    access_code=os.getenv("AI_ACCESS_CODE","")
    if access_code and len(access_code)<12: raise ValueError("AI_ACCESS_CODE must be at least 12 characters")
    @asynccontextmanager
    async def lifespan(app):
        provider=provider_override or VertexClient()
        app.state.provider=provider
        app.state.agent=AgentRunner(provider,Budget(env_int("AI_MAX_MODEL_CALLS",100,1,10000)))
        app.state.limiter=RateLimiter(env_int("AI_REQUESTS_PER_MINUTE",4,1,60))
        app.state.semaphore=asyncio.Semaphore(env_int("AI_CONCURRENCY",2,1,8))
        app.state.global_limiter=RateLimiter(env_int("AI_GLOBAL_REQUESTS_PER_MINUTE",10,1,100),slots=1)
        yield
        if provider_override is None: await provider.close()
    app=FastAPI(title="PrivScope",version="1.0.0",docs_url=None,redoc_url=None,openapi_url=None,lifespan=lifespan)

    @app.middleware("http")
    async def security_headers(request:Request,call_next):
        response=await call_next(request)
        response.headers["Content-Security-Policy"]="default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"
        response.headers["Referrer-Policy"]="no-referrer"
        response.headers["X-Content-Type-Options"]="nosniff"
        response.headers["X-Frame-Options"]="DENY"
        response.headers["Permissions-Policy"]="camera=(), microphone=(), geolocation=()"
        if request.url.path.startswith("/api/"): response.headers["Cache-Control"]="no-store"
        return response

    @app.get("/")
    async def home(): return FileResponse(ROOT/"index.html",headers={"Cache-Control":"no-cache"})
    @app.get("/healthz")
    async def health(): return {"status":"ok","version":"1.0.0"}
    @app.get("/api/status")
    async def status():
        return {"ai_available":bool(enable_ai and app.state.provider.configured),"access_code_required":bool(access_code),
                "privacy":"metadata-only","version":"1.0.0"}
    @app.post("/api/assess")
    async def assess(request:Request):
        if request.headers.get("sec-fetch-site") in {"cross-site","same-site"}:
            return error(403,"cross_origin","Cross-origin assessment is not permitted.")
        if request.headers.get("content-type","").split(";")[0].strip().lower()!="application/json":
            return error(415,"content_type","Only application/json metadata is accepted.")
        try:
            declared=int(request.headers.get("content-length") or 0)
        except ValueError:
            return error(400,"invalid_length","Invalid content length.")
        if declared>MAX_BODY or declared<0: return error(413,"body_limit","Metadata exceeds the request size limit.")
        data=bytearray()
        try:
            async for chunk in request.stream():
                if len(data)+len(chunk)>MAX_BODY: return error(413,"body_limit","Metadata exceeds the request size limit.")
                data.extend(chunk)
            parsed=json.loads(data,object_pairs_hook=duplicate_free,parse_constant=reject_constant)
            req=ExposureRequest.model_validate(parsed)
        except (ValueError,UnicodeError,RecursionError,ValidationError):
            # Never echo rejected user input or schema errors containing raw values.
            return error(422,"invalid_metadata","Invalid metadata schema. Only enumerated categories and document aliases are accepted.")
        assessment=analyze(req)
        default={"status":"not_requested","mode":"deterministic","report":deterministic_report(assessment).model_dump(),
                 "events":[],"model_calls":0,"error_code":None}
        if not req.use_ai: return {"assessment":assessment.model_dump(),"agent":default}
        if not enable_ai or not app.state.provider.configured:
            default.update(status="unavailable",error_code="ai_not_enabled")
            return {"assessment":assessment.model_dump(),"agent":default}
        if access_code and not hmac.compare_digest(request.headers.get("x-review-key","").encode(),access_code.encode()):
            return error(401,"access_code","The optional AI review requires its access code.")
        # IP is used only as a process-local throttle key. No forwarding headers are trusted.
        key=request.client.host if request.client else "unknown"
        if not await app.state.global_limiter.allow("global") or not await app.state.limiter.allow(key):
            return error(429,"rate_limit","AI review limit reached. Wait one minute or continue with local assessment.")
        try:
            await asyncio.wait_for(app.state.semaphore.acquire(),timeout=0.2)
        except asyncio.TimeoutError:
            return error(503,"busy","AI reviewers are busy. The local assessment remains available.")
        try:
            agent=await app.state.agent.run(assessment,req.purpose,req.recipient,req.link_mode)
        finally:
            app.state.semaphore.release()
        return {"assessment":assessment.model_dump(),"agent":agent}
    app.mount("/static",StaticFiles(directory=ROOT),name="static")
    return app

app=create_app()
