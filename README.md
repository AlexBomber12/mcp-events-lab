# MCP Events Lab

Can a signed webhook start a new hosted execution after the initiating chat ends? This single-user Rust experiment measures the server half. No model, telephone, background client or paid API required. Use synthetic values only.

## Choose exactly one inbound mode

Set LAB_AUTH_MODE explicitly before upgrading. Use bearer and a private LAB_TOKEN for local development. Use cloudflare behind Cloudflare Access Managed OAuth and Tunnel. Configure LAB_CF_ISSUER, LAB_CF_AUDIENCE and LAB_CF_ALLOWED_EMAIL in a protected environment. In that mode only Cf-Access-Jwt-Assertion authenticates requests. LAB_TOKEN is unnecessary during service operation. Keep LAB_KEY unchanged. Preserve existing volumes with the [offline upgrade procedure in Russian](docs/deployment-ru.md) before starting in Cloudflare mode. The service never needs a live user session to process queued deliveries.

## Local development

Use stable Rust 1.100.1, a native C compiler for bundled SQLite and Python 3.12. Run in a new checkout with no production environment. Bash commands follow.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r tests/requirements.txt
cargo build --locked
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --locked
cargo test dry_run
python tests/smoke.py
python tests/mutations.py
python tests/e2e.py
python tests/access_mutations.py
python tests/access.py
cargo install cargo-audit --locked
cargo audit
```

The Python suite starts the Rust test executable in a temporary directory with generated credentials, loopback sockets and an independent receiver. Never point a real client at it. To run the normal binary in a separate disposable directory use

```bash
export LAB_AUTH_MODE=bearer
export LAB_DB="$(mktemp -d)/lab.db"
export LAB_TOKEN="$(openssl rand -hex 24)" LAB_KEY="$(openssl rand -base64 32)"
cargo run --locked
```

POST Streamable HTTP to http://127.0.0.1:8080/mcp with Authorization Bearer from LAB_TOKEN. Health and database readiness are GET /health and /ready. The normal executable can contact public HTTPS receivers. Use only the isolated suite for local webhook tests.

Subscribe to task.information_required and task.completed with the same scenario before create_test_task. Example arguments are `{"scenario":"demo","requested_field":"code","idempotency_key":"demo-1"}`. Delay defaults to 300 seconds (2–3600). Use get_test_task with task_id. For provide_information send task_id, request_id, value and a new idempotency_key. Identifiers and synthetic answers allow 1–80 ASCII letters, digits, dot, underscore and hyphen. Optional description allows 200 printable ASCII characters. Reuse a key only for an identical operation.

## Local Linux AMD64 container

```bash
umask 077
test ! -e .env && printf 'LAB_AUTH_MODE=bearer\nLAB_KEY=%s\nLAB_TOKEN=%s\n' "$(openssl rand -base64 32)" "$(openssl rand -hex 24)" > .env
docker compose build
docker compose up --pull never --wait
curl -fsS http://127.0.0.1:18080/ready
docker compose down
```

Compose retains the named volume. Keep the same keys for its lifetime. Default local tag is ghcr.io/alexbomber12/mcp-events-lab:local for AlexBomber12/mcp-events-lab. No publishing workflow. Before upgrades stop the service, save the previous image under a unique local tag and take a protected offline volume snapshot together with separately secured keys. Roll back with `docker compose down`, restore the matching snapshot if schema changed, then `LAB_IMAGE=your-previous-local-tag docker compose up --no-build --pull never --wait`. Never use down -v for retained data. Restoring old outbox rows can duplicate sends. Reconcile revocations offline first.

Read [architecture](docs/architecture.md), [wire compatibility](docs/protocol-compatibility.md), [security](docs/security.md), [evidence](docs/verification.md) and [Russian live procedure](docs/live-experiment.md) before considering public access.
