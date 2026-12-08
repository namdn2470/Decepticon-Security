# Local stack startup on 2026-12-08

This records the local bring-up of the OSS Compose stack (`decepticon` project) on a
Linux host, the four defects that blocked it, and the checks that were actually
executed. It does not describe a hosted CI run, a release, or a provider contract
beyond what the live calls below show.

## Defects found and fixed

### `time-window-resumer` stayed permanently `unhealthy`

The service runs `python -m decepticon.cli time-window-resume --watch`, a client
that polls the LangGraph API. The shared `ghcr.io/bittersecurity/decepticon-langgraph`
image bakes a `HEALTHCHECK` that curls `http://localhost:2024/ok`; the resumer
inherited it, can never satisfy it (it serves no HTTP), and therefore failed every
`docker compose up --wait` invocation that the Go launcher performs.

`docker-compose.yml` now defines an explicit `healthcheck` for the service that
probes the real dependency — PID 1 alive plus the LangGraph server reachable on
`decepticon-net` — instead of the inherited self-HTTP probe.

### `make health` and `make status` inspected the wrong Compose project

The Go launcher pins the Compose project explicitly (`-p decepticon`, or
`decepticon-${DECEPTICON_STACK_NAME}`), while the Makefile invoked
`docker compose` without `-p`, so it targeted the directory-derived project name
and reported `service langgraph is not running` against an empty project.

`Makefile` now resolves `COMPOSE_PROJECT` the same way the launcher does
(`DECEPTICON_COMPOSE_PROJECT`, then `DECEPTICON_STACK_NAME`, then `decepticon`)
and passes `-p` on every target.

### Neo4j health check used a host-side password

`docker compose exec` does not inherit the host `.env`, so the check's
`NEO4J_PASSWORD` fallback did not match the password Neo4j was actually started
with. The check now reads `NEO4J_AUTH` from inside the container and strips the
`neo4j/` user prefix.

### Gemini credentials in the new authorization format were rejected

Google AI Studio issues authorization keys beginning `AQ.Ab` instead of the
legacy `AIza` standard keys. The prefix validation accepted only `AIza`, so a
valid Gemini credential looked unconfigured and the LLM factory fell back to the
unconfigured `LM Studio` placeholder route
(`lm_studio/your-lmstudio-model-here`).

Accepted prefixes now include both shapes in the three places that validate
them: `packages/decepticon/decepticon/llm/factory.py`
(`_KEY_PREFIX_HINTS`), `clients/launcher/internal/config/config.go`
(`keyFormatRules`, now a comma-separated prefix list), and
`runtime/quantum-agent/role_model_catalog.json`.

### Gemini free tier rejects the transformed prompt cache

Decepticon tags static system blocks with the Anthropic prompt-cache marker
(`cache_control: {"type": "ephemeral"}`). LiteLLM converts that into an explicit
Gemini `cachedContent` resource, and the Google free tier grants zero cached
content storage, so every model call failed:

```
TotalCachedContentStorageTokensPerModelFreeTier limit exceeded for
model gemini-3.8-flash: limit=0, requested=17866
```

`config/litellm_startup.py` now sets
`litellm.disable_anthropic_gemini_context_caching_transform = True` (override
with `DECEPTICON_DISABLE_GEMINI_CONTEXT_CACHING=0`). Providers with a real
cached-content quota are unaffected. `config/litellm.yaml` additionally routes
`gemini/gemini-3.8-flash` to `gemini/gemini-3.5-flash` and
`gemini/gemini-3.5-flash-lite` to `gemini/gemini-3.1-flash-lite` so a capacity
error degrades instead of failing the run.

## Checks actually executed

- `docker compose -p decepticon --profile cli --profile openshell up -d` with
  `DECEPTICON_VERSION=dev` images: `langgraph`, `litellm`, `postgres`,
  `neo4j`, `sandbox`, `skillogy`, `openshell-gateway` and
  `time-window-resumer` all report healthy or running; the resumer reports
  healthy with the new probe.
- `make health`: `kg: OK`, `neo4j: OK`.
- `docker compose -p decepticon logs langgraph`: every role resolves to a Gemini
  route, e.g. `Creating LLM for role 'analyst' → model 'gemini/gemini-3.8-flash'
  via http://litellm:4000`.
- Live agent run against the LangGraph API (`POST /threads`, then
  `POST /threads/{id}/runs/wait` with assistant `decepticon`): the run returned
  `PONG` with `model_name: gemini/gemini-3.8-flash`, 17,873 input tokens and
  168 output tokens. The `AQ.Ab` credential was accepted end to end.
- `clients/launcher` Go tests for the changed package:
  `go test ./internal/config/...` → `ok`.
- `packages/decepticon/tests/unit/llm/test_factory.py` inside the running
  `langgraph` container: `238 passed`. The runner needed `pytest` and
  `pytest-asyncio` installed into the container venv first; the image ships
  neither, and `pytest-asyncio` is required because the repository
  `pyproject.toml` sets `asyncio_mode`. The test environment must clear the
  host-provided provider variables (`OPENAI_API_KEY`, `LMSTUDIO_*`,
  `CUSTOM_OPENAI_*`, `ANTHROPIC_API_KEY`) because the container environment
  otherwise configures extra providers and changes the expected credential
  chain.

## Limitations

- The interactive CLI is an Ink/React terminal UI and requires a TTY. It cannot
  be driven from a non-interactive shell; the agent path was verified through
  the LangGraph HTTP API instead.
- The Gemini credential used here is a free-tier key. Provider entitlement,
  quota behavior and the 3.x flash fallback chain under sustained load were not
  measured.
- The `AQ.Ab` prefix is accepted based on the format Google AI Studio issues;
  no provider-side validation beyond a live successful call was performed.
- No OSS release was tagged or published, and no version was bumped.
