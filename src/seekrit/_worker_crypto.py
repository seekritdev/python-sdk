"""Open upgraded environment grants using the Worker's native ML-KEM when available."""
import base64
import hmac

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

from ._crypto import _decrypt_layers, _upgraded_grants
from .errors import SeekritCryptoError


def _native_subtle():
    from js import crypto
    subtle = crypto.subtle
    supports = getattr(subtle.constructor, "supports", None)
    if supports and supports("decapsulateBits", "ML-KEM-1024"):
        return subtle
    return None


def _open_hpke(shared, info, ciphertext):
    # RFC 9180 sections 4 and 5.1. Base mode, ML-KEM-1024 (0x0042),
    # HKDF-SHA512 (0x0003), AES-256-GCM (0x0002), first message (sequence 0).
    prefix = b"HPKE-v1HPKE" + bytes.fromhex("0042 0003 0002")

    def extract(salt, label, value=b""):
        return hmac.digest(salt, prefix + label + value, "sha512")

    context = b"\x00" + extract(b"", b"psk_id_hash") + extract(b"", b"info_hash", info)
    secret = extract(shared, b"secret")

    def expand(label, size):
        encoded = size.to_bytes(2, "big") + prefix + label + context
        return HKDFExpand(hashes.SHA512(), size, encoded).derive(secret)

    return AESGCM(expand(b"key", 32)).decrypt(expand(b"base_nonce", 12), ciphertext, None)


async def _native_keys(subtle, key, org_id, grants):
    from js import Uint8Array
    from pyodide.ffi import JsException, to_js

    try:
        private = await subtle.importKey(
            "raw-seed", to_js(key._seed), "ML-KEM-1024", False, to_js(["decapsulateBits"])
        )
        public = await subtle.getPublicKey(private, to_js(["encapsulateBits"]))
        raw = Uint8Array.new(await subtle.exportKey("raw-public", public)).to_bytes()
        public_id = "mlkem1024." + base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
        deks = []
        for grant in grants:
            enc, ciphertext = key._grant_parts(grant, org_id)
            bits = await subtle.decapsulateBits("ML-KEM-1024", private, to_js(enc))
            shared = Uint8Array.new(bits).to_bytes()
            deks.append(_open_hpke(shared, key._grant_info(grant, org_id, public_id), ciphertext))
        return deks
    except (JsException, ValueError, InvalidTag):
        raise SeekritCryptoError("ML-KEM-1024 grant authentication failed") from None


async def materialize_worker(response, key, interpolate):
    grants = _upgraded_grants(response)
    org_id = response.get("scope", {}).get("orgId")
    keys = []
    if grants:
        subtle = _native_subtle()
        if subtle is None:
            from ._pyodide_reader import unwrap_grants
            keys = unwrap_grants(key, org_id, grants)
        else:
            keys = await _native_keys(subtle, key, org_id, grants)
    return _decrypt_layers(response, key, interpolate, keys)
