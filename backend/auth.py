"""
Authentication utilities for Cyber Immune System.
Provides standard RFC 7519 HS256 JWT signing/verification without external dependencies,
as well as FastAPI security dependencies.
"""
import base64
import hashlib
import hmac
import json
import secrets
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from backend.config import settings
from database.db import get_db

security = HTTPBearer(auto_error=False)


# ---------------------------------------------------------------------------
# Pure-Python RFC 7519 HS256 JWT Implementation
# ---------------------------------------------------------------------------

def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('utf-8')


def _b64url_decode(data: str) -> bytes:
    padding = '=' * ((4 - len(data) % 4) % 4)
    return base64.urlsafe_b64decode((data + padding).encode('utf-8'))


class JWTException(Exception):
    pass


def encode_jwt(payload: Dict[str, Any], secret: str) -> str:
    header = {"typ": "JWT", "alg": "HS256"}
    header_bytes = json.dumps(header, separators=(',', ':')).encode('utf-8')
    payload_bytes = json.dumps(payload, separators=(',', ':')).encode('utf-8')

    segments = [_b64url_encode(header_bytes), _b64url_encode(payload_bytes)]
    signing_input = ".".join(segments).encode('utf-8')
    signature = hmac.new(secret.encode('utf-8'), signing_input, hashlib.sha256).digest()
    segments.append(_b64url_encode(signature))
    return ".".join(segments)


def decode_jwt(token: str, secret: str) -> Dict[str, Any]:
    parts = token.strip().split('.')
    if len(parts) != 3:
        raise JWTException("Invalid token format")

    signing_input = f"{parts[0]}.{parts[1]}".encode('utf-8')
    expected_sig = hmac.new(secret.encode('utf-8'), signing_input, hashlib.sha256).digest()
    actual_sig = _b64url_decode(parts[2])

    if not hmac.compare_digest(expected_sig, actual_sig):
        raise JWTException("Invalid token signature")

    payload_json = _b64url_decode(parts[1]).decode('utf-8')
    payload = json.loads(payload_json)

    if "exp" in payload:
        exp = payload["exp"]
        if isinstance(exp, (int, float)) and time.time() > exp:
            raise JWTException("Token has expired")

    return payload


# ---------------------------------------------------------------------------
# Token helpers
# ---------------------------------------------------------------------------

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    """Create a signed JWT access token."""
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + (
        expires_delta or timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    )
    to_encode.update({"exp": int(expire.timestamp())})
    return encode_jwt(to_encode, settings.SECRET_KEY)


def verify_token(token: str) -> dict:
    """Decode and verify a JWT token; raises HTTPException on failure."""
    try:
        return decode_jwt(token, settings.SECRET_KEY)
    except JWTException as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Could not validate credentials: {str(exc)}",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc


def generate_enrollment_token() -> str:
    """Generate a secure one-time enrollment token."""
    return secrets.token_urlsafe(32)


# ---------------------------------------------------------------------------
# FastAPI dependencies
# ---------------------------------------------------------------------------

def _extract_token(credentials: Optional[HTTPAuthorizationCredentials]) -> str:
    if credentials is None or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return credentials.credentials


async def get_current_agent(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security),
    db: Session = Depends(get_db),
):
    """Dependency: returns the agent row for the authenticated token."""
    from database.models import Agent

    token = _extract_token(credentials)
    payload = verify_token(token)
    agent_id: Optional[str] = payload.get("sub")
    if agent_id is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token payload")

    agent = db.query(Agent).filter(Agent.agent_uuid == agent_id, Agent.is_revoked == False).first()
    if agent is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Agent not found or revoked")
    return agent


async def get_current_admin(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security),
    db: Session = Depends(get_db),
):
    """Dependency: returns admin or raises HTTP 403."""
    token = _extract_token(credentials)
    payload = verify_token(token)
    role = payload.get("role")
    if role not in ("admin", "coordinator"):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin access required")
    return payload
