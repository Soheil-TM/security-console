"""Short, safe hints that let an admin recognise a saved secret.

A hint never holds more than a small part of the secret. A short secret shows
fewer characters, so the hint cannot be used to rebuild it.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import hashlib
import os
import re
import ssl
import tempfile
from datetime import UTC, datetime
from typing import Any

_PEM = re.compile(
    r"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", re.S
)


def secret_hint(secret: str) -> dict[str, Any] | None:
    """Return the first and last characters of a token, or None when empty."""

    text = str(secret or "")
    if not text:
        return None
    size = len(text)
    shown = 4 if size >= 20 else (3 if size >= 16 else 1)
    return {"start": text[:shown], "end": text[-shown:]}


def certificate_hint(pem: str) -> dict[str, Any] | None:
    """Return what identifies a CA certificate. A certificate is public."""

    found = _PEM.findall(str(pem or ""))
    if not found:
        return None
    body = "".join(found[0].split())
    hint: dict[str, Any] = {
        "start": body[:4],
        "end": body[-4:],
        "count": len(found),
        "subject": "",
        "issuer": "",
        "expires_at": "",
        "fingerprint": "",
    }
    try:
        raw = base64.b64decode(body, validate=True)
    except (binascii.Error, ValueError):
        return hint
    hint["fingerprint"] = hashlib.sha256(raw).hexdigest()
    details = _decode(ssl.DER_cert_to_PEM_cert(raw))
    hint["subject"] = _name(details.get("subject"))
    hint["issuer"] = _name(details.get("issuer"))
    stamp = details.get("notAfter")
    if stamp:
        with contextlib.suppress(ValueError):
            hint["expires_at"] = datetime.fromtimestamp(
                ssl.cert_time_to_seconds(str(stamp)), UTC
            ).isoformat()
    return hint


def _decode(pem: str) -> dict[str, Any]:
    decoder = getattr(getattr(ssl, "_ssl", None), "_test_decode_cert", None)
    if decoder is None:
        return {}
    handle = tempfile.NamedTemporaryFile(  # noqa: SIM115 - closed below
        "w", suffix=".pem", delete=False, encoding="ascii"
    )
    try:
        with handle:
            handle.write(pem)
        return dict(decoder(handle.name))
    except (OSError, ValueError):
        return {}
    finally:
        os.unlink(handle.name)


def _name(parts: Any) -> str:
    """Prefer the common name, then the organisation."""

    flat = {
        str(key): str(value)
        for group in parts or ()
        for key, value in group
    }
    return (
        flat.get("commonName")
        or flat.get("organizationName")
        or flat.get("organizationalUnitName")
        or ""
    )[:200]
