import re
import sqlite3
from pathlib import Path
from urllib.parse import quote

from fastapi import Body, Depends, FastAPI, File, Form, HTTPException, UploadFile, status
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, EmailStr, Field, field_validator

from . import auth, crypto, db, vault

BASE_DIR = Path(__file__).parent
TEMPLATES = BASE_DIR / "templates"
MAX_FILE_SIZE = 10 * 1024 * 1024  # 10 MB, plenty for a prototype

app = FastAPI(title="Q-TimeCapsule")
app.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")


def download(data: bytes, filename: str, media_type="application/octet-stream") -> Response:
    return Response(
        content=data,
        media_type=media_type,
        headers={"Content-Disposition": f"attachment; filename*=UTF-8''{quote(filename)}"},
    )


USERNAME_RE = re.compile(r"^[A-Za-z0-9_.@-]{3,50}$")


class RegisterRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=50)
    email: EmailStr | None = None
    password: str = Field(..., min_length=6, max_length=72)

    @field_validator("username")
    @classmethod
    def validate_username(cls, v: str) -> str:
        clean = v.strip()
        if not USERNAME_RE.match(clean):
            raise ValueError("Username must be 3-50 characters (letters, numbers, _, ., -, @).")
        return clean

    @field_validator("email", mode="before")
    @classmethod
    def blank_email_to_none(cls, v):
        if isinstance(v, str) and not v.strip():
            return None
        return v


class LoginRequest(BaseModel):
    username: str | None = None
    email: str | None = None
    password: str = Field(..., min_length=1, max_length=72)

    def identifier(self) -> str:
        ident = (self.username or self.email or "").strip()
        if not ident:
            raise HTTPException(400, "Username or email is required.")
        return ident


def _require_capsule_access(capsule_id: str, user: dict | None) -> None:
    try:
        vault.capsule_path(capsule_id)
    except FileNotFoundError:
        raise HTTPException(404, "Capsule not found.")
    if not vault.can_access_capsule(capsule_id, user["id"] if user else None):
        if user is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required to access this capsule.",
                headers={"WWW-Authenticate": "Bearer"},
            )
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied.")


# ---- pages ----

@app.get("/")
def landing():
    return FileResponse(TEMPLATES / "index.html")


@app.get("/vault")
def vault_page():
    return FileResponse(TEMPLATES / "vault.html")


# ---- auth API ----

@app.post("/api/auth/register", status_code=status.HTTP_201_CREATED)
@app.post("/auth/register", status_code=status.HTTP_201_CREATED, include_in_schema=False)
def register(payload: RegisterRequest):
    try:
        pw_hash = auth.hash_password(payload.password)
    except ValueError as e:
        raise HTTPException(400, str(e))
    try:
        user = db.create_user(payload.username, pw_hash, email=payload.email)
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Username or email already exists.")
    token = auth.create_access_token(user)
    return {"access_token": token, "token_type": "bearer", "user": user}


@app.post("/api/auth/login")
@app.post("/auth/login", include_in_schema=False)
def login(payload: LoginRequest):
    ident = payload.identifier()
    record = db.get_auth_user_by_identifier(ident)
    if record is None or not auth.verify_password(payload.password, record["password_hash"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username/email or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    user = {
        "id": record["id"],
        "username": record["username"],
        "email": record["email"],
        "created_at": record["created_at"],
    }
    token = auth.create_access_token(user)
    return {"access_token": token, "token_type": "bearer", "user": user}


@app.get("/api/auth/me")
@app.get("/auth/me", include_in_schema=False)
def auth_me(user: dict = Depends(auth.get_current_user)):
    return user


# ---- API ----

@app.get("/api/issuers")
def issuers():
    return [{"id": k, **v} for k, v in vault.ISSUERS.items()]


@app.get("/api/capsules")
def list_capsules(user: dict | None = Depends(auth.get_optional_user)):
    return vault.list_capsules(owner_id=user["id"] if user else None)


@app.get("/api/my-capsules")
@app.get("/my-capsules", include_in_schema=False)
def list_my_capsules(user: dict = Depends(auth.get_current_user)):
    return vault.list_capsules(owner_id=user["id"])


@app.post("/api/capsules")
async def create_capsule(
    file: UploadFile = File(...),
    issuer: str = Form("self"),
    user: dict | None = Depends(auth.get_optional_user),
):
    data = await file.read(MAX_FILE_SIZE + 1)
    if len(data) > MAX_FILE_SIZE:
        raise HTTPException(413, "File too large (max 10 MB).")
    try:
        return vault.create_capsule(
            data,
            file.filename or "document",
            issuer,
            owner_id=user["id"] if user else None,
        )
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.get("/api/capsules/{capsule_id}/export")
def export_capsule(capsule_id: str, user: dict | None = Depends(auth.get_optional_user)):
    """The portable capsule: evidence, signature and encrypted document (no keys)."""
    _require_capsule_access(capsule_id, user)
    path = vault.capsule_path(capsule_id)
    summary = vault.get_capsule_summary(capsule_id)
    return download(path.read_bytes(), summary["filename"] + ".qtc", "application/json")


@app.get("/api/capsules/{capsule_id}/document")
def open_document(capsule_id: str, user: dict | None = Depends(auth.get_optional_user)):
    """Decrypt the stored document with the key manager's ML-KEM secret key."""
    _require_capsule_access(capsule_id, user)
    try:
        name, data = vault.open_document(capsule_id)
    except FileNotFoundError:
        raise HTTPException(404, "Capsule not found.")
    except crypto.CryptoError as e:
        raise HTTPException(500, str(e))
    return download(data, name)


@app.post("/api/verify")
def verify(payload: dict = Body(...)):
    """Verify a document fingerprint (computed in the browser; the file is never uploaded).

    Body: {"sha512": "...", "capsule": {"evidence": ..., "signature": ...}}
    "capsule" is optional: without it, the server looks the fingerprint up in its vault.
    """
    sha512 = str(payload.get("sha512", "")).lower()
    if len(sha512) != 128:
        raise HTTPException(400, "A SHA-512 fingerprint is required.")

    capsule = payload.get("capsule")
    if capsule is None:
        capsule = vault.find_by_fingerprint(sha512)
        if capsule is None:
            return {"verdict": "not_found"}
    if not isinstance(capsule, dict) or "evidence" not in capsule or "signature" not in capsule:
        raise HTTPException(400, "That is not a Q-TimeCapsule capsule.")

    return vault.verify(capsule["evidence"], capsule["signature"], sha512)
