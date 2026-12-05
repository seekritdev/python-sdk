"""Zero-knowledge read path, byte-compatible with ``@seekrit/crypto``.

Three steps, matching ``crates/seekrit-core`` and ``packages/crypto``:

1. Recover the service token's P-256 private key  (:class:`TokenKey`).
2. Unwrap each environment DEK                     (:meth:`TokenKey.unwrap_dek`).
3. Decrypt each secret                             (:func:`decrypt_secret`).

Blob formats (all segments base64url, no padding):

* token       ``skt_<id>_v2.<auth secret>.<pkcs8 private key>``
* wrapped DEK ``wd1.<ephemeral pub (raw SEC1)>.<hkdf salt>.<iv>.<ciphertext||tag>``
* secret      ``sc1.<iv>.<ciphertext||tag>``
"""

from __future__ import annotations

import base64
import json
import re
import sys
from typing import Dict, List

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import load_der_private_key

from ._interpolate import interpolate_secrets
from .errors import SeekritCryptoError

_HKDF_INFO = b"seekrit/wrap-dek/v1"
# Only the first two underscores are separators; the key segment may contain "_".
_TOKEN_RE = re.compile(r"^(skt_[0-9A-Za-z]+)_(?:v2\.[A-Za-z0-9_-]{43}\.)?([A-Za-z0-9_-]+)$")


_UPGRADED = re.compile(r"(skt_[0-9A-Za-z]+)_v3\.([A-Za-z0-9_-]{43})\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]{85}[AQgw])")
_GENERATION = re.compile(r"(?:[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)", re.I)
_ENVELOPE = re.compile(r"wd3\.([A-Za-z0-9_-]{2090}[AEIMQUYcgkosw048])\.([A-Za-z0-9_-]{64})")


def service_token_auth(token: str) -> str:
    """Extract the wire credential; never send a legacy private-key token."""
    upgraded = _UPGRADED.fullmatch(token)
    if upgraded:
        return upgraded[1] + "_v2." + upgraded[2]
    match = re.fullmatch(r"(skt_[0-9A-Za-z]+_v2\.[A-Za-z0-9_-]{43})(?:\.[A-Za-z0-9_-]+)?", token)
    if not match:
        raise SeekritCryptoError("a v2 service token is required for API access; replace legacy tokens in the dashboard")
    return match.group(1)


def _b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _split_blob(blob: str, prefix: str, segments: int) -> List[str]:
    parts = blob.split(".")
    if not parts or parts[0] != prefix:
        raise SeekritCryptoError(f'expected a "{prefix}" blob, got "{parts[0] if parts else ""}"')
    if len(parts) != segments + 1 or any(p == "" for p in parts):
        raise SeekritCryptoError(f'malformed "{prefix}" blob')
    return parts[1:]


def secret_aad(environment_id: str, name: str) -> bytes:
    """AAD binding a secret ciphertext to its environment and name."""
    return f"{environment_id}/{name}".encode("utf-8")


class TokenKey:
    """The P-256 private key recovered from a ``skt_...`` service token."""

    __slots__ = ("token_id", "_private_key", "_seed", "_recipient")

    def __init__(self, token_id: str, private_key: ec.EllipticCurvePrivateKey, seed=None) -> None:
        self.token_id = token_id
        self._private_key = private_key
        self._seed = seed
        self._recipient = None

    @classmethod
    def parse(cls, token: str) -> "TokenKey":
        upgraded = _UPGRADED.fullmatch(token)
        match = upgraded or _TOKEN_RE.fullmatch(token)
        if not match:
            raise SeekritCryptoError("not a valid seekrit service token")
        token_id, key_b64 = match[1], (match[3] if upgraded else match[2])
        try:
            key = load_der_private_key(_b64url_decode(key_b64), password=None)
        except Exception as exc:  # noqa: BLE001 - opaque on purpose
            raise SeekritCryptoError("service token private key is corrupted") from exc
        if not isinstance(key, ec.EllipticCurvePrivateKey):
            raise SeekritCryptoError("service token key is not an EC private key")
        return cls(token_id, key, _b64url_decode(upgraded[4]) if upgraded else None)

    @property
    def supports_mlkem(self) -> bool:
        return self._seed is not None

    def _grant_parts(self, layer: dict, org_id: str) -> tuple[bytes, bytes]:
        generation = layer.get("keyGeneration", "legacy")
        wrapped = layer.get("wrappedDek")
        envelope = _ENVELOPE.fullmatch(wrapped) if isinstance(wrapped, str) else None
        if (
            not self.supports_mlkem
            or not isinstance(generation, str) or not _GENERATION.fullmatch(generation)
            or not isinstance(org_id, str) or not org_id
            or not isinstance(layer.get("environmentId"), str) or not layer["environmentId"]
            or not envelope
            or layer.get("recipient") != {"principalType": "service_token", "principalId": self.token_id}
        ):
            raise SeekritCryptoError("invalid ML-KEM-1024 grant for this environment and service token")
        return _b64url_decode(envelope[1]), _b64url_decode(envelope[2])

    def _grant_info(self, layer: dict, org_id: str, public: str) -> bytes:
        context = [
            "seekrit/environment-grant/wd3", org_id, layer["environmentId"],
            "service_token", self.token_id, layer["keyGeneration"], public,
        ]
        return json.dumps(context, ensure_ascii=False, separators=(",", ":")).encode()

    def open_layer(self, layer: dict, org_id: str) -> bytes:
        if layer.get("keyGeneration", "legacy") == "legacy" and layer.get("recipient") is None:
            return self.unwrap_dek(layer["wrappedDek"])
        encapsulation, ciphertext = self._grant_parts(layer, org_id)
        from cryptography.hazmat.primitives import hpke
        from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM1024PrivateKey
        if self._recipient is None:
            private = MLKEM1024PrivateKey.from_seed_bytes(self._seed)
            public = base64.urlsafe_b64encode(private.public_key().public_bytes_raw()).rstrip(b"=").decode("ascii")
            self._recipient = private, "mlkem1024." + public
        private, public = self._recipient
        info = self._grant_info(layer, org_id, public)
        suite = hpke.Suite(hpke.KEM.MLKEM1024, hpke.KDF.HKDF_SHA512, hpke.AEAD.AES_256_GCM)
        try:
            return suite.decrypt(encapsulation + ciphertext, private, info)
        except (InvalidTag, ValueError) as exc:
            raise SeekritCryptoError("ML-KEM-1024 grant authentication failed") from exc

    def unwrap_dek(self, wrapped: str) -> bytes:
        """Recover a 32-byte environment DEK from a ``wd1.`` blob."""
        eph_b64, salt_b64, iv_b64, ct_b64 = _split_blob(wrapped, "wd1", 4)
        try:
            peer = ec.EllipticCurvePublicKey.from_encoded_point(
                ec.SECP256R1(), _b64url_decode(eph_b64)
            )
            shared = self._private_key.exchange(ec.ECDH(), peer)
            wrapping_key = HKDF(
                algorithm=hashes.SHA256(),
                length=32,
                salt=_b64url_decode(salt_b64),
                info=_HKDF_INFO,
            ).derive(shared)
            dek = AESGCM(wrapping_key).decrypt(_b64url_decode(iv_b64), _b64url_decode(ct_b64), None)
        except (InvalidTag, ValueError) as exc:
            raise SeekritCryptoError(
                "DEK unwrap failed: wrong private key or tampered grant"
            ) from exc
        if len(dek) != 32:
            raise SeekritCryptoError("unwrapped DEK has wrong length")
        return dek


def decrypt_secret(dek: bytes, blob: str, aad: bytes) -> str:
    """Decrypt an ``sc1.`` secret ciphertext to its UTF-8 plaintext."""
    iv_b64, ct_b64 = _split_blob(blob, "sc1", 2)
    try:
        plaintext = AESGCM(dek).decrypt(_b64url_decode(iv_b64), _b64url_decode(ct_b64), aad)
    except (InvalidTag, ValueError) as exc:
        raise SeekritCryptoError(
            "secret decryption failed: wrong key, tampered data, or mismatched context"
        ) from exc
    return plaintext.decode("utf-8")


def _upgraded_grants(response: dict):
    fields = ("environmentId", "keyGeneration", "recipient", "wrappedDek")
    return [
        {field: layer.get(field) for field in fields}
        for layer in response["layers"] if layer.get("keyGeneration", "legacy") != "legacy"
    ]


def materialize(
    resolve_response: dict, key: TokenKey, *, interpolate: bool = True
) -> Dict[str, str]:
    """Decrypt every layer and merge by precedence.

    ``layers`` arrive lowest precedence first (composed groups, then the app
    environment); later layers overwrite earlier ones on a name collision.

    ``${OTHER_SECRET}`` references are then expanded over the merged result (so a
    reference sees whichever layer won the name). Pass ``interpolate=False`` to
    get the stored text instead.
    """
    keys = None
    if sys.platform == "emscripten" and key.supports_mlkem:
        grants = _upgraded_grants(resolve_response)
        if grants:
            from ._pyodide_reader import unwrap_grants
            keys = unwrap_grants(key, resolve_response.get("scope", {}).get("orgId"), grants)
    return _decrypt_layers(resolve_response, key, interpolate, keys)


def _decrypt_layers(response, key, interpolate, upgraded_keys=None) -> Dict[str, str]:
    keys = iter(upgraded_keys) if upgraded_keys is not None else None
    org_id = response.get("scope", {}).get("orgId")
    merged: Dict[str, str] = {}
    for layer in response["layers"]:
        if keys is not None and layer.get("keyGeneration", "legacy") != "legacy":
            dek = next(keys)
        else:
            dek = key.open_layer(layer, org_id)
        env_id = layer["environmentId"]
        for secret in layer["secrets"]:
            merged[secret["name"]] = decrypt_secret(
                dek, secret["ciphertext"], secret_aad(env_id, secret["name"])
            )
    if not interpolate:
        return merged
    return interpolate_secrets(merged).values
