"""Runs inside workerd, against a host fixture server holding only test vectors."""

from unittest.mock import patch

from seekrit import SeekritApiError, SeekritCryptoError, SeekritError, _crypto, _pyodide_reader, _worker_crypto
from seekrit.cloudflare import AsyncClient
from vectors import VECTORS
from workers import Response, WorkerEntrypoint


class Default(WorkerEntrypoint):
    async def fetch(self, request):
        def client(path="ok", **kwargs):
            return AsyncClient(
                token=VECTORS["token"],
                api_url=f"{self.env.FIXTURE_URL}/{path}",
                **kwargs,
            )

        values = await client(overrides={"shared": "dev&with=other:prod"}).resolve()
        assert values == VECTORS["expectedManagedValues"]
        assert await client().get("SHARED") == "from-app"
        assert await client().get("MISSING", "fallback") == "fallback"
        raw = await client(interpolate=False).resolve()
        assert raw["REFERENCING"] == "url=${DATABASE_URL};shared=${SHARED}"
        passed = ["golden vectors", "encoded overrides", "get", "literal references"]

        def upgraded(path):
            return AsyncClient(token=self.env.SEEKRIT_TOKEN, api_url=f"{self.env.FIXTURE_URL}/{path}")

        native = self.env.EXPECT_NATIVE == "yes"
        with patch.object(_worker_crypto, "_native_keys", wraps=_worker_crypto._native_keys) as web_crypto, \
             patch.object(_pyodide_reader, "unwrap_grants", wraps=_pyodide_reader.unwrap_grants) as wasm, \
             patch.object(_crypto, "decrypt_secret", wraps=_crypto.decrypt_secret) as decrypt:
            assert await upgraded("ok").resolve() == VECTORS["expectedManagedValues"]
            web_crypto.assert_not_awaited()
            wasm.assert_not_called()
            decrypt.reset_mock()
            assert (await upgraded("pq").resolve())["RESULT"] == "postgres://group/db|from-mlkem-branch"
            assert decrypt.call_count == 6  # group, app and branch values all opened by the SDK
            assert web_crypto.await_count == int(native) and wasm.call_count == int(not native)
            grants = (web_crypto if native else wasm).call_args.args[-1]
            assert len(grants) == 2
            assert all(set(g) == {"keyGeneration", "environmentId", "recipient", "wrappedDek"} for g in grants)
            for path in ("pq-wrong-recipient", "pq-wrong-generation", "pq-swapped-name"):
                try:
                    await upgraded(path).resolve()
                except SeekritCryptoError:
                    pass
                else:
                    raise AssertionError(f"{path} was accepted")
            if native:
                wasm.assert_not_called()
        passed.append("mixed grants via " + ("native Web Crypto" if native else "Wasm"))

        for path, error_type in [
            ("unauthorized", SeekritApiError),
            ("tampered", SeekritCryptoError),
            ("malformed", SeekritError),
            ("redirect", SeekritError),
            ("slow-body", SeekritError),
        ]:
            try:
                await client(
                    path, timeout=0.05 if path == "slow-body" else 10
                ).resolve()
            except error_type as exc:
                if path == "unauthorized":
                    assert (exc.status, exc.code) == (401, "unauthorized")
                if path == "slow-body":
                    assert str(exc) == "resolve request timed out"
            else:
                raise AssertionError(f"{path} did not fail closed")
            passed.append(path)

        # A failure must not poison future resolves or return cached plaintext.
        assert await client().resolve() == VECTORS["expectedManagedValues"]
        return Response.from_json({"passed": passed})
