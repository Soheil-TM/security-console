"""Exchange registry credentials for a read-only token using its saved CA."""
from __future__ import annotations

import base64
import http.client
import json
import ssl
from contextlib import closing
from urllib.parse import quote, urlencode, urlsplit
from urllib.request import parse_http_list, parse_keqv_list


def repository_pull_token(ref: str, username: str, password: str, ca_cert: str) -> str:
    authority, _, image = ref.partition("/")
    origin = urlsplit("https://" + authority)
    repository, at, version = image.partition("@")
    if not at:
        repository, sep, version = image.rpartition(":")
        if not sep:
            repository, version = image, "latest"
    if not origin.hostname or origin.username or origin.password or not repository or not version:
        raise RuntimeError("Invalid private registry image reference.")
    tls = ssl.create_default_context(cadata=ca_cert)
    endpoint = "/v2/" + quote(repository, safe="/") + "/manifests/" + quote(version, safe=":")
    with closing(http.client.HTTPSConnection(origin.hostname, origin.port or 443, timeout=15, context=tls)) as conn:
        conn.request("HEAD", endpoint)
        with conn.getresponse() as response:
            challenge = response.getheader("WWW-Authenticate") or ""
            scheme, _, fields = challenge.partition(" ")
            if response.status != 401 or scheme.lower() != "bearer" or len(fields) > 8192:
                raise RuntimeError("Registry did not return a Bearer challenge.")
    params = parse_keqv_list(parse_http_list(fields))
    realm = urlsplit(params.get("realm", ""))
    if (realm.scheme != "https" or realm.hostname != origin.hostname
            or (realm.port or 443) != (origin.port or 443) or realm.username or realm.password
            or realm.query or realm.fragment or not realm.path.startswith("/") or realm.path.startswith("//")):
        raise RuntimeError("Registry token endpoint must use the saved HTTPS origin.")
    query = {"scope": "repository:" + repository + ":pull", "account": username}
    if params.get("service"):
        query["service"] = params["service"]
    basic = base64.b64encode((username + ":" + password).encode()).decode("ascii")
    with closing(http.client.HTTPSConnection(origin.hostname, origin.port or 443, timeout=15, context=tls)) as conn:
        conn.request("GET", realm.path + "?" + urlencode(query), headers={"Authorization": "Basic " + basic})
        with conn.getresponse() as response:
            if response.status != 200:
                raise RuntimeError("Registry rejected the repository pull-token request.")
            raw = response.read(32769)
    if len(raw) > 32768:
        raise RuntimeError("Registry token response is too large.")
    try:
        data = json.loads(raw)
    except (ValueError, UnicodeError):
        raise RuntimeError("Invalid registry token response.") from None
    token = (data.get("token") or data.get("access_token")) if isinstance(data, dict) else None
    if not isinstance(token, str) or not token.strip():
        raise RuntimeError("Registry returned no repository pull token.")
    return token.strip()
