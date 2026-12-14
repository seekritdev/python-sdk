# seekrit — Python SDK

Read-path SDK for [seekrit](https://seekrit.dev), a zero-knowledge secrets
manager and credential broker for AI agents. Authenticate with a service
token, resolve your environment, and get **decrypted** secrets — the API only
ever returns ciphertext; decryption happens in your process.

> This repo is a **read-only mirror** published from seekrit's monorepo so the
> code that holds your token and decrypts plaintext is auditable. Don't commit
> here — it's overwritten on each sync. Issues and PRs welcome.

## Install

```sh
pip install seekrit
```

Requires Python 3.11+. The only dependency is [`cryptography`](https://cryptography.io).

## Usage

```python
import seekrit

client = seekrit.Client()            # token from $SEEKRIT_TOKEN
secrets = client.resolve()           # {"DATABASE_URL": "postgres://…", …}

db_url = client.get("DATABASE_URL")
api_key = client.get("API_KEY", default="")
```

Load everything into the process environment:

```python
import os, seekrit
seekrit.Client().into_env()          # existing os.environ vars win by default
print(os.environ["DATABASE_URL"])
```

### Configuration

| Argument | Env var | Default |
| --- | --- | --- |
| `token` | `SEEKRIT_TOKEN` | — (required) |
| `api_url` | `SEEKRIT_API_URL` | `https://api.seekrit.dev` |
| `overrides` | — | `{}` |
| `timeout` | — | `30.0` (seconds) |

A service token binds to a single app environment (plus its composed group
slices). To pull a different environment slice of a composed group, pass
`overrides` (the `?with=` override):

```python
seekrit.Client(overrides={"shared": "dev"}).resolve()
```

### Errors

- `SeekritApiError` — non-2xx from the API; has `.status` and `.code`
  (`"unauthorized"`, `"forbidden"`, `"not_found"`, …).
- `SeekritCryptoError` — a token or ciphertext could not be parsed/decrypted.
- `SeekritError` — base class (also covers network failures).

The client is **fail-closed**: any resolve or decrypt failure raises rather than
returning partial results.

## Cloudflare Python Workers

Use the native asynchronous client inside a Worker handler, passing the token
from the Worker's secret binding:

```python
from seekrit.cloudflare import AsyncClient

secrets = await AsyncClient(token=self.env.SEEKRIT_TOKEN).resolve()
api_key = await AsyncClient(token=self.env.SEEKRIT_TOKEN).get("API_KEY")
```

`AsyncClient` accepts the same configuration arguments as `Client`, uses
`workers.fetch` without a thread pool, and decrypts secret values locally with
`cryptography`. For upgraded environment keys it uses Workers Web Crypto when
the runtime exposes ML-KEM-1024, or the SDK's bundled Wasm module otherwise.
Both paths use the same `SEEKRIT_TOKEN`. The example's default settings support
mixed legacy and upgraded environments.
Its timeout covers fetching and reading the response; redirects are refused.
Each `resolve()` or `get()` fetches again, with no plaintext cache. Resolve once
and reuse the mapping within a handler when you need several keys.

Keep values in the handler, rather than loading `os.environ` or persistent
Cloudflare storage. The existing `AsyncSeekritTransport` adapters still resolve
through a thread executor and are not this Workers integration.

The adapter is new in this source change; the previous 0.10.0 release does not
include it. The [runnable example](examples/cloudflare-workers) uses the local
SDK checkout until a release containing `seekrit.cloudflare` is published.
See the [integration guide](https://seekrit.dev/docs/guides/cloudflare-python-workers)
for Pywrangler setup, FastAPI, and deployment.

## Notebooks

`seekrit.load()` is the one-call form: resolve, load `os.environ`, done. Put it
at the top of a notebook or script.

```python
import seekrit

seekrit.load()
```

It's built around the two ways a notebook leaks a credential:

- **No token in a cell.** `load()` takes the token from `$SEEKRIT_TOKEN`, and
  when there isn't one it asks through a password prompt (ipykernel routes
  `getpass` to the notebook frontend) — so the token stays in kernel memory
  instead of being saved into the `.ipynb`. Pass `prompt=False` to never ask, or
  set `SEEKRIT_TOKEN` for headless runs like `papermill`.
- **No values in cell outputs.** `load()` returns the names it loaded and the
  scope they came from — never the values — so displaying it in a cell writes a
  summary into the notebook file and nothing more.

```python
loaded = seekrit.load()
loaded                       # <seekrit: 7 secrets loaded from acme/analytics/staging: API_KEY, …>
len(loaded)                  # 7
"DATABASE_URL" in loaded     # True
os.environ["DATABASE_URL"]   # the value lives here, not on the result
```

Re-running the cell refreshes: `load()` defaults to `override=True`, unlike
`into_env()`, so a rotated secret takes effect on a re-run rather than being
skipped as already-set. Pass `override=False` to keep what the environment
already has (those names are then listed in `loaded.skipped`).

This guards the summary, not your own cells — `print(os.environ["API_KEY"])`
still writes a secret into the notebook. Strip outputs before committing.

## Hold a placeholder instead of a key

`seekrit.transport` substitutes `{{seekrit:NAME}}` placeholders into outbound
requests — URL, headers (including inside an `Authorization: Basic`
credential, so `httpx.BasicAuth("user", "{{seekrit:API_PASSWORD}}")` works), and
body — so a provider key is never in your source, your `.env`, or
`os.environ`:

```bash
pip install 'seekrit[httpx]'
```

```python
import httpx
from openai import OpenAI
from seekrit.transport import SeekritTransport

client = OpenAI(
    api_key="{{seekrit:OPENAI_API_KEY}}",
    http_client=httpx.Client(
        transport=SeekritTransport(allow={"api.openai.com": ["OPENAI_API_KEY"]}),
    ),
)
```

One transport covers every Python agent toolkit, because they all reach the
network through the same `http_client=`: LangChain's `ChatOpenAI`, Pydantic AI's
`OpenAIProvider`, the OpenAI Agents SDK's `set_default_openai_client`,
LlamaIndex's `OpenAI`. Use `AsyncSeekritTransport` for the async client.

For a client built on [httpx2](https://github.com/pydantic/httpx2) — a separate
distribution, whose `BaseTransport` is unrelated to httpx's — import the same
classes from `seekrit.transport_httpx2` instead, after
`pip install 'seekrit[httpx2]'`. Same arguments, same behaviour; the TypeSafe SDK
is one such client.

The allowlist is the boundary, and it is default-deny: a name that is not
permitted toward that host, method, and path is refused, and so is a name that
did not resolve. Neither sends the request.

A rule also covers **ports**, and naming none means HTTPS on 443 only — the same
reading as `seekrit-proxy`. The same hostname on another port is another
service, and `http://` would send the credential unencrypted, so either needs
the port listed; listing replaces the 443 default rather than adding to it:

```python
from seekrit.transport import AllowRule, SeekritTransport

SeekritTransport(
    rules=[AllowRule(host="localhost", http_ports=(3000,), allow=("STRIPE_SECRET_KEY",))],
)
```

A refusal answers with the same **403** the proxy answers with, carrying
`x-seekrit-refusal` and the secret's name but never its value. That is on
purpose: a provider SDK wraps anything its HTTP layer raises into an opaque
connection error *and retries it*, so raising would turn a denied placeholder
into "Connection error" after six attempts. Pass `refusal="raise"` to get the typed error
instead.

### LangChain middleware

`pip install 'seekrit[langchain]'` adds agent middleware that scopes credentials
to a single tool call:

```python
from langchain.agents import create_agent
from seekrit.langchain import SeekritCredentials

agent = create_agent(
    model=model,
    tools=[refund, search],
    context_schema=Context,
    middleware=[
        SeekritCredentials(
            scope=lambda ctx: {"tenants": ctx.tenant},
            tools={"refund": ["STRIPE_SECRET_KEY"]},
        ),
    ],
)
```

`refund` may substitute the Stripe key; `search` may substitute nothing. `scope`
also picks which tenant's secrets to resolve, per request, without rebuilding
the model. Pair it with `require_scope=True` on the transport so a lost context
fails closed. Details:
<https://seekrit.dev/docs/guides/agent-proxy/in-process>.

### Pydantic AI

`pip install 'seekrit[pydantic-ai]'` adds a `WrapperToolset` that scopes each
tool call:

```python
from pydantic_ai import Agent
from pydantic_ai.toolsets import FunctionToolset
from seekrit.pydantic_ai import SeekritToolset, Scope, use_scope

agent = Agent(
    "openai:gpt-5.6-terra",
    deps_type=Deps,
    toolsets=[
        SeekritToolset(
            FunctionToolset([refund, search]),
            scope=lambda deps: {"tenants": deps.tenant},
            tools={"refund": ["STRIPE_SECRET_KEY"]},
        )
    ],
)

# A toolset only wraps tools; wrap the run to cover the model call too.
with use_scope(Scope(overrides={"tenants": tenant})):
    result = await agent.run(prompt, deps=Deps(tenant=tenant))
```

### CrewAI

`pip install 'seekrit[crewai]'` adds CrewAI's own interception contract, plus
hooks that scope credentials per **agent** as well as per tool — the bound that
matters when several agents share one process:

```python
from crewai import LLM
from seekrit.crewai import SeekritCredentials, SeekritInterceptor, ensure_intercepted

llm = ensure_intercepted(
    LLM(
        model="openai/gpt-5.6-terra",
        api_key="{{seekrit:OPENAI_API_KEY}}",
        interceptor=SeekritInterceptor(
            allow={
                "api.openai.com": ["OPENAI_API_KEY"],
                "api.stripe.com": ["STRIPE_SECRET_KEY"],
            },
            require_scope=True,
        ),
    )
)

with SeekritCredentials(
    agents={"Researcher": ["OPENAI_API_KEY"]},
    tools={"refund": ["OPENAI_API_KEY", "STRIPE_SECRET_KEY"]},
):
    crew.kickoff()
```

Both lists are exhaustive and are intersected, so the `Researcher` cannot reach
Stripe even by calling `refund`, and an agent added later starts with nothing.
`ensure_intercepted` is worth the line: a model string that routes to CrewAI's
LiteLLM fallback accepts an interceptor and never calls it.

Because it runs in your process, this is a weaker boundary than the
[egress proxy](https://seekrit.dev/docs/guides/agent-proxy). What it does buy:
the value exists only inside one HTTP call, so it never reaches model context, a
tool result, or a trace exporter — nor an environment-scraping bug in a
dependency.

## Hermes Agent

Installing this package registers two secret sources for
[Hermes Agent](https://hermes-agent.nousresearch.com), so the agent's provider
credentials arrive from seekrit at startup instead of sitting in
`~/.hermes/.env`. Both are inert until a `secrets:` section enables one.

```yaml
secrets:
  sources: [seekrit]
  seekrit:
    enabled: true
```

`seekrit` is the **bulk** source — one environment, whole. `seekrit_refs` is the
**mapped** one, for explicit `VAR: skt://NAME` bindings, renames, and reading
more than one environment. Full guide:
[seekrit.dev/docs/guides/ai-agents/hermes](https://seekrit.dev/docs/guides/ai-agents/hermes).

## LiteLLM

A [LiteLLM](https://docs.litellm.ai) gateway can read its provider keys through
seekrit, so `config.yaml` names credentials it does not contain and the
deployment's environment holds none of them.

LiteLLM loads a custom secret manager from a **file beside `config.yaml`**, not
from an installed package — it splits the configured path on `.` into exactly
two parts — so a two-line shim is required:

```python
# seekrit_secret_manager.py
from seekrit.litellm import SeekritSecretManager  # noqa: F401
```

```yaml
general_settings:
  key_management_system: custom
  key_management_settings:
    custom_secret_manager: seekrit_secret_manager.SeekritSecretManager
    access_mode: read_only

model_list:
  - model_name: gpt-5.6-terra
    litellm_params:
      model: openai/gpt-5.6-terra
      api_key: os.environ/OPENAI_API_KEY
```

A name seekrit does not hold falls back to the process environment, so adoption
can be partial. The gateway still holds the plaintext while it runs; to keep
provider keys out of it entirely, put `{{seekrit:OPENAI_API_KEY}}` in the
environment and run LiteLLM behind the egress proxy in forward mode. Full guide:
[seekrit.dev/docs/guides/frameworks/litellm](https://seekrit.dev/docs/guides/frameworks/litellm).

## Secret references

A secret's value may reference another with `${OTHER_SECRET}`. References are
stored literally and expanded here, after the layers are merged — so a reference
picks up whichever layer won that name, and rotating the referenced secret
updates every value that uses it. `$${OTHER_SECRET}` is a literal; an unknown
name is left as written; a reference cycle raises. Full rules:
[seekrit.dev/docs/guides/references](https://seekrit.dev/docs/guides/references).

```python
client = seekrit.Client(interpolate=False)   # get the stored text instead
```

## Zero-knowledge

`GET /v1/resolve` returns ciphertext plus a data-encryption key wrapped to your
token's public key. This SDK recovers the token's private key, unwraps the DEK
(ML-KEM-1024 HPKE for upgraded environments, P-256 for legacy layers), and decrypts each secret
(AES-256-GCM, AAD-bound to `environmentId/NAME`) — the exact scheme used by the
CLI, `seekrit run`, and every other seekrit client. See
[seekrit.dev/docs](https://seekrit.dev/docs/concepts/encryption).

## License

MIT

## Service token v2

Keep one `SEEKRIT_TOKEN`: `skt_<id>_v2.<auth-secret>.<private-key>`.
An upgraded v3 bundle adds a local ML-KEM-1024 seed to the same `SEEKRIT_TOKEN`. A single resolve can combine upgraded and legacy layers. The client sends only `skt_<id>_v2.<auth-secret>` to the API and uses the private
key locally to decrypt. Legacy tokens are rejected before any API request;
upgrade clients and replace legacy tokens through the dashboard. A stolen
HTTP credential cannot decrypt environment payloads, but stealing the full
local bundle still exposes the private key. Treat the full bundle as a secret.
