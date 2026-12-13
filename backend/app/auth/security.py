from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import bcrypt
import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.config import settings
from app.db.models import User
from app.db.session import get_db

bearer_scheme = HTTPBearer(auto_error=False)

ROLE_RANK = {"viewer": 1, "analyst": 2, "admin": 3}


@dataclass(frozen=True)
class ActorContext:
    username: str
    display_name: str
    role: str
    authenticated: bool


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))
    except ValueError:
        return False


def create_access_token(user: User) -> str:
    now = datetime.now(UTC)
    payload = {
        "sub": user.username,
        "name": user.display_name or user.username,
        "role": user.role,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=settings.auth_token_expire_minutes)).timestamp()),
    }
    return jwt.encode(payload, settings.auth_secret, algorithm="HS256")


def ensure_default_admin(db: Session) -> None:
    if not settings.auth_enabled:
        return
    existing = db.query(User).filter(User.username == settings.default_admin_username).first()
    if not existing:
        db.add(
            User(
                username=settings.default_admin_username,
                display_name="Workbench Admin",
                password_hash=hash_password(settings.default_admin_password),
                role="admin",
                is_active=True,
            )
        )
        db.commit()


def get_current_actor(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> ActorContext:
    if not settings.auth_enabled:
        return ActorContext(
            username="local-analyst",
            display_name="Local Workbench User",
            role="admin",
            authenticated=False,
        )

    if credentials is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    try:
        payload = jwt.decode(credentials.credentials, settings.auth_secret, algorithms=["HS256"])
        username = str(payload.get("sub", ""))
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid or expired token: {exc}",
        ) from exc

    user = db.query(User).filter(User.username == username, User.is_active.is_(True)).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found or inactive")

    return ActorContext(
        username=user.username,
        display_name=user.display_name or user.username,
        role=user.role,
        authenticated=True,
    )


def require_role(min_role: str) -> Callable[[ActorContext], ActorContext]:
    required_rank = ROLE_RANK.get(min_role, 1)

    def _guard(actor: ActorContext = Depends(get_current_actor)) -> ActorContext:
        if ROLE_RANK.get(actor.role, 0) < required_rank:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{min_role}' or higher required",
            )
        return actor

    return _guard
