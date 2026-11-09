from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit.service import write_event
from app.auth.schemas import Credentials, MeResponse, TokenResponse
from app.core.deps import get_current_user
from app.core.jwt import create_access_token
from app.core.passwords import WeakPasswordError, hash_password, validate_policy, verify_password
from app.db.db import get_session
from app.models.user import User


router = APIRouter(prefix="/auth")


@router.post("/register", response_model=TokenResponse)
def register(credentials: Credentials, request: Request, db: Session = Depends(get_session)):
    email = credentials.email.lower()

    if db.scalar(select(User).where(User.email == email)) is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Email is already exist.")

    try:
        validate_policy(credentials.password, user_inputs=[email])
    except WeakPasswordError as ex:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(ex))

    user = User(
        email=email,
        password_hash=hash_password(credentials.password),
        is_active=True,
        is_admin=False,
    )

    db.add(user)
    db.commit()

    write_event(
        db=db,
        event_type="user.created",
        actor_id=user.id,
        ip=request.client.host,
        user_agent=request.headers.get("user-agent"),
        metadata={"email": user.email},
    )

    return TokenResponse(access_token=create_access_token(sub=user.id), token_type="bearer")


@router.post("/login", response_model=TokenResponse)
def login(credentials: Credentials, request: Request, db: Session = Depends(get_session)):
    email = credentials.email.lower()
    user = db.scalar(select(User).where(User.email == email))

    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials.",
        )

    if not verify_password(credentials.password, user.password_hash):
        write_event(
            db=db,
            event_type="user.login.failure",
            actor_id=user.id,
            ip=request.client.host,
            user_agent=request.headers.get("user-agent"),
            metadata={"email": user.email, "reason": "bad_password"},
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials.",
        )

    if not user.is_active:
        write_event(
            db=db,
            event_type="user.login.failure",
            actor_id=user.id,
            ip=request.client.host,
            user_agent=request.headers.get("user-agent"),
            metadata={"email": user.email, "reason": "inactive"},
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials.",
        )

    write_event(
        db=db,
        event_type="user.login.success",
        actor_id=user.id,
        ip=request.client.host,
        user_agent=request.headers.get("user-agent"),
        metadata={"email": user.email},
    )

    return TokenResponse(access_token=create_access_token(sub=user.id), token_type="bearer")


@router.get("/me", response_model=MeResponse)
def me(user: User = Depends(get_current_user)):
    return MeResponse(id=user.id, email=user.email, is_admin=user.is_admin)
