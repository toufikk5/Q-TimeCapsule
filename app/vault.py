"""Capsule creation, storage and verification.

Everything is kept on disk inside the project's `storage/` folder:

    storage/capsules/<id>.qtc              exportable capsule (evidence + signature + encrypted document)
    storage/key_manager/documents/<id>.key ML-KEM secret key for that capsule
    storage/key_manager/issuers/<id>.json  ML-DSA signing keys of the demo issuers

Private keys live apart from the encrypted documents, as the context's
"Key manager" box suggests. In a real deployment they would sit in an HSM/KMS.
"""

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

from . import crypto, db

STORAGE = Path(__file__).resolve().parent.parent / "storage"
CAPSULES = STORAGE / "capsules"
DOC_KEYS = STORAGE / "key_manager" / "documents"
ISSUER_KEYS = STORAGE / "key_manager" / "issuers"

FORMAT = "Q-TimeCapsule/1"

# Demo issuers. "self" means the user uploaded it themselves: the platform signs
# the evidence (proving preservation and date), but the origin is not verified.
ISSUERS = {
    "self": {"name": "Self-uploaded", "type": "self"},
    "demo-university": {"name": "Demo University", "type": "institution"},
    "demo-employer": {"name": "Demo Employer", "type": "institution"},
    "demo-notary": {"name": "Demo Notary", "type": "institution"},
}


def _init() -> None:
    for d in (CAPSULES, DOC_KEYS, ISSUER_KEYS):
        d.mkdir(parents=True, exist_ok=True)
    for issuer_id in ISSUERS:
        path = ISSUER_KEYS / f"{issuer_id}.json"
        if not path.exists():
            pk, sk = crypto.signing_keypair()
            path.write_text(json.dumps({"public_key": crypto.b64(pk), "secret_key": crypto.b64(sk)}))


def _issuer_keys(issuer_id: str) -> tuple[bytes, bytes]:
    keys = json.loads((ISSUER_KEYS / f"{issuer_id}.json").read_text())
    return crypto.unb64(keys["public_key"]), crypto.unb64(keys["secret_key"])


def status_of(evidence: dict) -> str:
    return "verified" if evidence["issuer"]["type"] == "institution" else "review"


def _summary(capsule: dict, owner_id: int | None = None) -> dict:
    ev = capsule["evidence"]
    return {
        "id": ev["capsule_id"],
        "filename": ev["document"]["filename"],
        "size": ev["document"]["size"],
        "sha512": ev["document"]["sha512"],
        "issuer": ev["issuer"]["name"],
        "issuer_type": ev["issuer"]["type"],
        "created_at": ev["created_at"],
        "status": status_of(ev),
        "owner_id": owner_id,
    }


# ---- public API ----

def create_capsule(
    data: bytes,
    filename: str,
    issuer_id: str,
    owner_id: int | None = None,
) -> dict:
    if issuer_id not in ISSUERS:
        raise ValueError("Unknown issuer.")
    capsule_id = uuid.uuid4().hex
    issuer_pk, issuer_sk = _issuer_keys(issuer_id)

    evidence = {
        "capsule_id": capsule_id,
        "document": {"filename": filename, "size": len(data), "sha512": crypto.fingerprint(data)},
        "issuer": {
            "id": issuer_id,
            **ISSUERS[issuer_id],
            "signature_public_key": crypto.b64(issuer_pk),
        },
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "protection": {
            "version": 1,
            "fingerprint": "SHA-512",
            "signature": "ML-DSA-65",
            "encryption": "ML-KEM-768 + HKDF-SHA-256 + AES-256-GCM",
            "timestamp": "server clock (trusted timestamping not yet implemented)",
        },
    }

    kem_pk, kem_sk = crypto.encryption_keypair()
    capsule = {
        "format": FORMAT,
        "evidence": evidence,
        "signature": {"algorithm": "ML-DSA-65", "value": crypto.sign(evidence, issuer_sk)},
        "encrypted_document": crypto.encrypt(data, kem_pk, aad=capsule_id.encode()),
    }

    (DOC_KEYS / f"{capsule_id}.key").write_bytes(kem_sk)
    (CAPSULES / f"{capsule_id}.qtc").write_text(json.dumps(capsule, indent=1))
    db.set_capsule_owner(capsule_id, owner_id, evidence["created_at"])
    return _summary(capsule, owner_id=owner_id)


def list_capsules(owner_id: int | None = None, include_all: bool = False) -> list[dict]:
    owners = db.list_capsule_owners()
    items = []
    for p in CAPSULES.glob("*.qtc"):
        capsule = json.loads(p.read_text())
        cid = capsule["evidence"]["capsule_id"]
        cid_owner = owners.get(cid)
        if include_all or cid_owner == owner_id:
            items.append(_summary(capsule, owner_id=cid_owner))
    return sorted(items, key=lambda c: c["created_at"], reverse=True)


def get_capsule_summary(capsule_id: str) -> dict:
    capsule = json.loads(capsule_path(capsule_id).read_text())
    return _summary(capsule, owner_id=db.get_capsule_owner(capsule_id))


def can_access_capsule(capsule_id: str, user_id: int | None) -> bool:
    owner_id = db.get_capsule_owner(capsule_id)
    if owner_id is None:
        return True
    return user_id is not None and owner_id == user_id


def capsule_path(capsule_id: str) -> Path:
    path = CAPSULES / f"{capsule_id}.qtc"
    # capsule ids are uuid hex, reject anything else (no path tricks)
    if not (len(capsule_id) == 32 and capsule_id.isalnum()) or not path.exists():
        raise FileNotFoundError(capsule_id)
    return path


def open_document(capsule_id: str) -> tuple[str, bytes]:
    capsule = json.loads(capsule_path(capsule_id).read_text())
    kem_sk = (DOC_KEYS / f"{capsule_id}.key").read_bytes()
    data = crypto.decrypt(capsule["encrypted_document"], kem_sk, aad=capsule_id.encode())
    if crypto.fingerprint(data) != capsule["evidence"]["document"]["sha512"]:
        raise crypto.CryptoError("Decrypted document does not match its fingerprint.")
    return capsule["evidence"]["document"]["filename"], data


def find_by_fingerprint(sha512: str) -> dict | None:
    for p in CAPSULES.glob("*.qtc"):
        capsule = json.loads(p.read_text())
        if capsule["evidence"]["document"]["sha512"] == sha512:
            return capsule
    return None


def verify(evidence: dict, signature: dict, sha512: str) -> dict:
    """Check a document's fingerprint against a capsule's signed evidence."""
    issuer = evidence.get("issuer", {})
    issuer_id = issuer.get("id")
    claimed_pk = issuer.get("signature_public_key", "")

    trusted = issuer_id in ISSUERS and crypto.b64(_issuer_keys(issuer_id)[0]) == claimed_pk
    signature_ok = trusted and crypto.verify_signature(
        evidence, signature.get("value", ""), crypto.unb64(claimed_pk)
    )
    integrity_ok = evidence.get("document", {}).get("sha512") == sha512.lower()

    if not (integrity_ok and signature_ok):
        verdict = "failed"
    else:
        verdict = status_of(evidence)

    return {
        "verdict": verdict,
        "checks": {
            "integrity": integrity_ok,
            "signature": signature_ok,
            "trusted_issuer": trusted,
        },
        "document": evidence.get("document", {}),
        "issuer": {"name": issuer.get("name"), "type": issuer.get("type")},
        "created_at": evidence.get("created_at"),
        "protection": evidence.get("protection", {}),
    }


_init()
