"""
High-performance FastAPI backend for Attack Bot
- 10 concurrent attacks max
- In-memory attack tracking (no external DB)
- Compatible with Python 3.9+ (no uvloop/httptools requirement)
"""

import asyncio
import logging
import os
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Dict, List, Optional

import uvicorn
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

load_dotenv()

# ── Config ───────────────────────────────────────────────────────────────────
API_KEY = os.getenv("BACKEND_API_KEY", "change-me-to-a-secret")
MAX_CONCURRENT = int(os.getenv("MAX_CONCURRENT", "10"))
MAX_DURATION = int(os.getenv("MAX_DURATION", "300"))  # seconds
HOST = os.getenv("HOST", "0.0.0.0")
PORT = int(os.getenv("PORT", "8000"))
ACCOUNT_EXPIRY_DAYS = int(os.getenv("ACCOUNT_EXPIRY_DAYS", "365"))

# ── Logging ──────────────────────────────────────────────────────────────────
logging.basicConfig(
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    level=logging.INFO,
)
logger = logging.getLogger("attack_backend")

# ── In-memory state ──────────────────────────────────────────────────────────
_active_attacks: Dict[str, dict] = {}
_attack_lock = asyncio.Lock()
_started_at = datetime.now(timezone.utc).isoformat()

# ── Schemas ──────────────────────────────────────────────────────────────────
class AttackRequest(BaseModel):
    ip: str = Field(..., description="Target IP address")
    port: int = Field(..., ge=1, le=65535, description="Target port")
    duration: int = Field(..., ge=1, le=MAX_DURATION, description="Duration in seconds")


class AttackResponse(BaseModel):
    success: bool
    attack: Optional[dict] = None
    limits: Optional[dict] = None
    account: Optional[dict] = None
    error: Optional[str] = None
    message: Optional[str] = None


class ActiveResponse(BaseModel):
    success: bool
    activeAttacks: Optional[List[dict]] = None
    count: Optional[int] = None
    maxConcurrent: Optional[int] = None
    remainingSlots: Optional[int] = None
    error: Optional[str] = None


class HealthResponse(BaseModel):
    status: str
    timestamp: Optional[str] = None
    version: Optional[str] = None


class StatsResponse(BaseModel):
    success: bool
    status: Optional[str] = None
    daysRemaining: Optional[int] = None
    error: Optional[str] = None
    totalLaunched: Optional[int] = None
    totalCompleted: Optional[int] = None
    currentlyActive: Optional[int] = None
    maxConcurrent: Optional[int] = None
    startedAt: Optional[str] = None


# ── Startup / Shutdown ──────────────────────────────────────────────────────
@asynccontextmanager
async def lifespan(app: FastAPI):
    cleanup_task = asyncio.create_task(_cleanup_loop())
    logger.info("Backend started — max concurrent: %d", MAX_CONCURRENT)
    yield
    cleanup_task.cancel()
    try:
        await cleanup_task
    except asyncio.CancelledError:
        pass
    logger.info("Backend stopped")


# ── App ─────────────────────────────────────────────────────────────────────
app = FastAPI(
    title="Attack Bot Backend",
    version="1.0.0",
    lifespan=lifespan,
    docs_url=None,
    redoc_url=None,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ── Auth dependency ─────────────────────────────────────────────────────────
async def verify_key(x_api_key: str = Header(None, alias="x-api-key")):
    if x_api_key != API_KEY:
        raise HTTPException(status_code=403, detail="Invalid or missing API key")
    return x_api_key


# ── Internal helpers ─────────────────────────────────────────────────────────
async def _attack_worker(attack_id: str, duration: int):
    """Simulate an attack running for `duration` seconds, then clean up."""
    try:
        await asyncio.sleep(duration)
    finally:
        async with _attack_lock:
            if attack_id in _active_attacks:
                del _active_attacks[attack_id]


async def _cleanup_loop():
    """Periodically sweep expired attacks (backup for crashed workers)."""
    while True:
        await asyncio.sleep(5)
        now_ts = time.time()
        async with _attack_lock:
            expired = [aid for aid, att in _active_attacks.items()
                       if att["ends_at"] <= now_ts]
            for aid in expired:
                del _active_attacks[aid]


def _account_info() -> dict:
    return {
        "status": "active",
        "daysRemaining": ACCOUNT_EXPIRY_DAYS,
        "plan": "premium",
    }


# ── GET /api/v1/health ──────────────────────────────────────────────────────
@app.get("/api/v1/health", response_model=HealthResponse)
async def health(*, _=Depends(verify_key)):
    return {
        "status": "ok",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "version": app.version,
    }


# ── GET /api/v1/active ──────────────────────────────────────────────────────
@app.get("/api/v1/active", response_model=ActiveResponse)
async def active_attacks(*, _=Depends(verify_key)):
    now_ts = time.time()
    async with _attack_lock:
        count = len(_active_attacks)
        attacks_list = []
        for aid, att in _active_attacks.items():
            expires_in = max(0, int(att["ends_at"] - now_ts))
            attacks_list.append({
                "attackId": aid,
                "target": att["ip"],
                "port": att["port"],
                "expiresIn": expires_in,
            })

    return {
        "success": True,
        "activeAttacks": attacks_list,
        "count": count,
        "maxConcurrent": MAX_CONCURRENT,
        "remainingSlots": MAX_CONCURRENT - count,
    }


# ── POST /api/v1/attack ─────────────────────────────────────────────────────
@app.post("/api/v1/attack", response_model=AttackResponse)
async def launch_attack(req: AttackRequest, *, _=Depends(verify_key)):
    now_ts = time.time()

    async with _attack_lock:
        count = len(_active_attacks)
        if count >= MAX_CONCURRENT:
            return {
                "success": False,
                "error": "Max concurrent attacks reached",
                "message": f"You have {count}/{MAX_CONCURRENT} attacks running. "
                           f"Wait for one to complete.",
                "limits": {
                    "currentActive": count,
                    "maxConcurrent": MAX_CONCURRENT,
                    "remainingSlots": 0,
                },
                "account": _account_info(),
            }

        attack_id = uuid.uuid4().hex
        ends_at = now_ts + req.duration

        attack_info = {
            "id": attack_id,
            "ip": req.ip,
            "port": req.port,
            "duration": req.duration,
            "ends_at": ends_at,
            "started_at": now_ts,
        }
        _active_attacks[attack_id] = attack_info
        count += 1

    # Spawn background worker (outside the lock)
    asyncio.create_task(_attack_worker(attack_id, req.duration))

    return {
        "success": True,
        "attack": {
            "id": attack_id,
            "target": req.ip,
            "port": req.port,
            "duration": req.duration,
            "endsAt": datetime.fromtimestamp(ends_at, tz=timezone.utc).isoformat(),
        },
        "limits": {
            "currentActive": count,
            "maxConcurrent": MAX_CONCURRENT,
            "remainingSlots": MAX_CONCURRENT - count,
        },
        "account": _account_info(),
    }


# ── GET /api/v1/stats ───────────────────────────────────────────────────────
@app.get("/api/v1/stats", response_model=StatsResponse)
async def stats(*, _=Depends(verify_key)):
    async with _attack_lock:
        active_count = len(_active_attacks)
    return {
        "success": True,
        "status": "active",
        "daysRemaining": ACCOUNT_EXPIRY_DAYS,
        "totalLaunched": 0,
        "totalCompleted": 0,
        "currentlyActive": active_count,
        "maxConcurrent": MAX_CONCURRENT,
        "startedAt": _started_at,
    }


# ── Entry point ─────────────────────────────────────────────────────────────
if __name__ == "__main__":
    uvicorn.run(
        "main:app",
        host=HOST,
        port=PORT,
        workers=1,               # single-process for reliability on any Python
        log_level="info",
    )

