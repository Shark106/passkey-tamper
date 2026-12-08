#!/usr/bin/env python3
"""Pack extension directory to CRX3 (Chromium format). Requires: pip install cryptography"""
import hashlib
import io
import json
import os
import struct
import sys
import zipfile
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding


def _varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n:
            break
    return bytes(out)


def _ld(field: int, data: bytes) -> bytes:
    return _varint((field << 3) | 2) + _varint(len(data)) + data


def crx_id_from_pubkey(pub_der: bytes) -> str:
    h = hashlib.sha256(pub_der).digest()[:16]
    return "".join(chr(ord("a") + (b >> 4)) + chr(ord("a") + (b & 0x0F)) for b in h)


def zip_extension(src_dir: Path) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for root, dirs, files in os.walk(src_dir):
            dirs[:] = [d for d in dirs if not d.startswith("_") and d not in (".git",)]
            for name in files:
                if name.lower() in ("key.pem", ".ds_store"):
                    continue
                full = Path(root) / name
                if full.name == "manifest.json":
                    data = json.loads(full.read_text(encoding="utf-8"))
                    data.pop("update_url", None)
                    zf.writestr(
                        str(full.relative_to(src_dir)).replace("\\", "/"),
                        json.dumps(data, separators=(",", ":"), ensure_ascii=False),
                    )
                    continue
                arc = str(full.relative_to(src_dir)).replace("\\", "/")
                zf.write(full, arc)
    return buf.getvalue()


def pack_crx3(src_dir: Path, pem_path: Path, out_path: Path) -> str:
    priv = serialization.load_pem_private_key(pem_path.read_bytes(), password=None)
    pub = priv.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    ext_id = crx_id_from_pubkey(pub)

    signed_data = _ld(1, ext_id.encode("ascii")) + _ld(2, pub)
    signed_header = struct.pack("<I", len(signed_data)) + signed_data
    signature = priv.sign(signed_header, padding.PKCS1v15(), hashes.SHA256())

    proof = _ld(1, pub) + _ld(2, signature)
    header = _ld(1, proof) + _ld(3, signed_data)

    zip_data = zip_extension(src_dir)
    blob = b"Cr24" + struct.pack("<I", 3) + struct.pack("<I", len(header)) + header + zip_data
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(blob)
    return ext_id


def main():
    if len(sys.argv) != 4:
        print("usage: pack_crx3.py <extension_dir> <key.pem> <output.crx>", file=sys.stderr)
        sys.exit(2)
    src, pem, out = map(Path, sys.argv[1:4])
    if not src.is_dir():
        sys.exit(f"extension dir not found: {src}")
    if not pem.is_file():
        sys.exit(f"key.pem not found: {pem}")
    ext_id = pack_crx3(src, pem, out)
    print(ext_id)


if __name__ == "__main__":
    main()
