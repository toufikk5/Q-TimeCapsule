# Q-TimeCapsule

*Time changes. Trust shouldn't.*

A FastAPI prototype of a vault that keeps important documents **and the proof that they are authentic**,
using post-quantum cryptography. See `data/Q-TimeCapsule_Context.pdf` for the full concept.

## What a capsule contains

| Protection      | Algorithm                                   | Purpose                                   |
|-----------------|---------------------------------------------|-------------------------------------------|
| Confidentiality | ML-KEM-768 (FIPS 203) + HKDF-SHA-256 + AES-256-GCM | Nobody can read the document        |
| Integrity       | SHA-512 fingerprint                         | Any modification is detected              |
| Authenticity    | ML-DSA-65 (FIPS 204) signature over the evidence | Proves who certified the document    |
| Time evidence   | Server timestamp (trusted timestamping: to do) | When it was sealed                     |

A capsule is exported as a `.qtc` JSON file: `evidence` (filename, size, SHA-512, issuer, date, algorithms),
`signature` and `encrypted_document`. It never contains the decryption key.

## Pages

- `/`: landing page with **Verify a document**. The file is hashed with SHA-512 in the browser and only the
  fingerprint is sent. The server looks it up, or you can provide an exported capsule.
- `/vault`: personal vault. Create capsules (self-uploaded = *Review*, signed by a demo institution = *Verified*),
  open (decrypt) documents and export capsules.

## Run (everything stays inside this folder)

```bash
export UV_CACHE_DIR="$PWD/.cache/uv"          # keep uv's cache inside the project
uv venv .venv && uv pip install --python .venv -r requirements.txt
.venv/bin/uvicorn app.main:app --reload
```

Open http://127.0.0.1:8000 (use `localhost`/`127.0.0.1`: the browser's SHA-512 API needs a secure context).

Data is written to `storage/` (git-ignored). Delete that folder to start fresh.

## Prototype caveats

- No accounts or login yet. The vault is a single demo user.
- The "key manager" is a folder (`storage/key_manager/`). Production needs an HSM/KMS.
- Demo institutions are local signing keys, not real organisations.
- Timestamps come from the server clock, not a trusted timestamping authority.
- `kyber-py` / `dilithium-py` are pure-Python and not constant-time. Use `liboqs-python` for production.
