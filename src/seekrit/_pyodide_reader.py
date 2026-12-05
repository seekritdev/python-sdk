"""Unwrap upgraded grants when the runtime lacks native ML-KEM."""
import base64
import ctypes
import json
from functools import lru_cache
from pathlib import Path

from .errors import SeekritCryptoError


@lru_cache(maxsize=1)
def _reader():
    reader = ctypes.CDLL(str(Path(__file__).with_name("libseekrit_reader.so")))
    reader.seekrit_prepare.argtypes = [ctypes.c_size_t]
    reader.seekrit_prepare.restype = ctypes.c_void_p
    reader.seekrit_unwrap_grants.argtypes = []
    reader.seekrit_unwrap_grants.restype = ctypes.c_size_t
    reader.seekrit_output.argtypes = []
    reader.seekrit_output.restype = ctypes.c_void_p
    return reader


def unwrap_grants(key, org_id, grants):
    reader = _reader()
    seed = base64.urlsafe_b64encode(key._seed).rstrip(b"=").decode("ascii")
    payload = json.dumps({"tokenId": key.token_id, "seed": seed, "orgId": org_id, "grants": grants}).encode()
    # Pyodide is single-threaded. This call has no suspension points.
    try:
        ctypes.memmove(reader.seekrit_prepare(len(payload)), payload, len(payload))
        size = reader.seekrit_unwrap_grants()
        if size != 32 * len(grants):
            raise SeekritCryptoError("environment grant authentication failed")
        ptr = reader.seekrit_output()
        return [ctypes.string_at(ptr + offset, 32) for offset in range(0, size, 32)]
    finally:
        reader.seekrit_prepare(0)
