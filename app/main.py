from pathlib import Path
from urllib.parse import quote

from fastapi import Body, FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles

from . import crypto, vault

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


# ---- pages ----

@app.get("/")
def landing():
    return FileResponse(TEMPLATES / "index.html")


@app.get("/vault")
def vault_page():
    return FileResponse(TEMPLATES / "vault.html")


# ---- API ----

@app.get("/api/issuers")
def issuers():
    return [{"id": k, **v} for k, v in vault.ISSUERS.items()]


@app.get("/api/capsules")
def list_capsules():
    return vault.list_capsules()


@app.post("/api/capsules")
async def create_capsule(file: UploadFile = File(...), issuer: str = Form("self")):
    data = await file.read(MAX_FILE_SIZE + 1)
    if len(data) > MAX_FILE_SIZE:
        raise HTTPException(413, "File too large (max 10 MB).")
    try:
        return vault.create_capsule(data, file.filename or "document", issuer)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.get("/api/capsules/{capsule_id}/export")
def export_capsule(capsule_id: str):
    """The portable capsule: evidence, signature and encrypted document (no keys)."""
    try:
        path = vault.capsule_path(capsule_id)
    except FileNotFoundError:
        raise HTTPException(404, "Capsule not found.")
    summary = next(c for c in vault.list_capsules() if c["id"] == capsule_id)
    return download(path.read_bytes(), summary["filename"] + ".qtc", "application/json")


@app.get("/api/capsules/{capsule_id}/document")
def open_document(capsule_id: str):
    """Decrypt the stored document with the key manager's ML-KEM secret key."""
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
