"""Protect audit evidence: SHA-256 manifest + read-only files + integrity verification.

    python Python/evidence_protect.py seal   exports/audit_export.csv
    python Python/evidence_protect.py verify exports/audit_export.csv     (exit 0 = intact, 3 = TAMPERED)
"""
import hashlib
import os
import stat
import sys
from datetime import datetime

MANIFEST = "exports/manifest.sha256"


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def load_manifest(path=MANIFEST):
    out = {}
    if os.path.exists(path):
        for line in open(path, encoding="utf-8"):
            parts = line.split()
            if len(parts) >= 2:
                out[parts[1]] = parts[0]
    return out


def seal(path, manifest=MANIFEST):
    digest = sha256(path)
    m = load_manifest(manifest)
    os.makedirs(os.path.dirname(manifest) or ".", exist_ok=True)
    if os.path.exists(manifest):
        os.chmod(manifest, stat.S_IREAD | stat.S_IWRITE)
    m[os.path.basename(path)] = digest
    with open(manifest, "w", encoding="utf-8") as f:
        for name, d in sorted(m.items()):
            f.write(f"{d}  {name}\n")
    os.chmod(path, stat.S_IREAD)                      # read-only
    os.chmod(manifest, stat.S_IREAD)
    print(f"SEALED   {os.path.basename(path)}  sha256={digest[:16]}...  ({datetime.now():%Y-%m-%d %H:%M:%S})")
    return digest


def verify(path, manifest=MANIFEST):
    expected = load_manifest(manifest).get(os.path.basename(path))
    if expected is None:
        print("UNKNOWN  no hash recorded for", path)
        return False
    ok = sha256(path) == expected
    print(("INTACT   " if ok else "TAMPERED ") + os.path.basename(path))
    return ok


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in ("seal", "verify"):
        sys.exit(__doc__)
    if sys.argv[1] == "seal":
        seal(sys.argv[2])
    else:
        sys.exit(0 if verify(sys.argv[2]) else 3)
