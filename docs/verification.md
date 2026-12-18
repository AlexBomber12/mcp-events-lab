# Access verification • 2026-12-18

Baseline c06e66c subsequently passed [Linux CI](https://github.com/AlexBomber12/mcp-events-lab/actions/runs/50389125112). For this change use the push run matching the exact main SHA. The old Windows-only record below is historical.

| Security property | Expected and observed on disposable Windows host | Reproduce |
|---|---|---|
| Origin filter | Invalid signatures, issuer including array, audience, type, time, missing claims, unsigned and wrong algorithms, duplicate, malformed and oversized assertions rejected. Authorization and cookies cannot replace an assertion. Spoofed identity denied. Valid proxy headers accepted. Database dump unchanged across rejection probes. | python tests/access.py |
| Rotation and faults | Eight simultaneous cold requests triggered one fetch. Twenty unknown IDs during cooldown caused no additional fetch. Previous and new keys accepted, removed key rejected. Cold outage and expired cache returned 503. Fresh cached key survived failed refresh. Timeout, disconnect, malformed, empty and oversized sets failed closed. | tests/access.py, Keys and exercise |
| Stable namespace | Wrong bearer and implicit adoption failed. Explicit bind, rollback and rebind preserved task ID and subscription ID. Changed configured user refused startup. Same email with changed subject after restart and forbidden unsubscribe returned 403. | tests/access.py, legacy.db fixture |
| Asynchronous processing | Independent Python cryptography generated ephemeral RSA keys. Actual Rust HTTP handlers processed initialization, notification, discovery, subscriptions and writes. After process termination and JWT expiration, two signed requests arrived before any new JWKS call. Renewal preserved subscription IDs. Exactly one completion after duplicate write. No deliveries after unsubscribe. Sentinel checks passed. | tests/access.py and receiver.py |
| Security mutations | Four unique disposable Rust edits skipped signature, issuer, audience or email validation respectively. Each failed on its named negative control. Unmodified suite passed before and after. No survivors. | python tests/access_mutations.py |
| Regression | Formatting, strict locked Clippy, locked build, 3 Rust tests, normal smoke, two receiver mutations and disconnected bearer E2E passed | README commands |

A fresh independent static reviewer identified the reassigned-email risk, a bounded cold refresh cancellation delay and missing negative tests. The revised implementation pins the first verified subject digest and rejects changes, documents the 30-second cooldown and tests cold failure, still-fresh keys, signed oversized assertions and denied access to real fixture records. Separate adversarial review checked issuer parsing, SDK header handling, trusted key selection, transactional binding, ciphertext association and rollback. The locked audit scanned 241 dependencies against 1662 advisories with no findings. Static review did not execute the revised suite. SQLite subjects are hashed, not anonymized. First enrollment trusts the configured policy and signed email. Blocking or rotating Access sessions cannot revoke a worker's existing grant.

CI also builds a local AMD64 image and exercises bearer health, restart, offline bind, Cloudflare readiness without LAB_TOKEN, legacy rejection and unbind. Real TLS retrieval, Cloudflare policy, OAuth redirects, Tunnel routing and hosted Work and Dot remain NOT_TESTED. The independent issuer substitutes only the remote key source and never accepts production credentials.

## Historical verification record • 2026-12-18

Local host Windows AMD64, temporary stable Rust 1.100.1 GNU, w64devkit 2.12.1, CPython 3.12.16 and official Python MCP 1.30.0. The host lacked a Rust toolchain. The temporary GCC installation needed its combined libgcc archive copied under the linker name libgcc_eh.a. This is host setup only. No target Linux binary was executed.

## Matrix and observed evidence

| Requirement | Method and acceptance | Evidence |
|---|---|---|
| Locked build and lint | cargo build --locked, cargo fmt --check, cargo clippy --all-targets --all-features -- -D warnings must exit zero | Passed locally |
| Parsing, security, retry boundaries | cargo test, checks::boundaries rejects bad destinations, special IPs and key lengths, verifies UTC encoding and retry classes | Passed |
| Dry run | checks::dry_run executes real schedule twice in memory, signs, routes only matching scenario, rolls back and counts zero rows in all five tables | Passed without worker or socket |
| Real executable | python tests/smoke.py checks readiness, missing credential 401, untrusted Origin 403, malformed body rejected, both definitions | Passed on loopback |
| Independent standard client | python tests/e2e.py official() initializes, lists precisely three tools and creates a delayed task through HTTP | Passed. Context closed before scheduling clock advances |
| Extension | Same suite uses raw HTTP JSON-RPC, two definitions, four distinct grants, challenge cache, refresh with null TTL, short TTL expiry, unsubscribe twice, invalid key and wrong echo | Passed. No delivery to expired or removed recipient |
| Ownership and writes | Other principal rejected on real task, conflicting create and stale reply rejected, four concurrent first creates yield one ID, duplicate reply leaves one result | Passed. Temporary file SQLite |
| Outbox and recovery | Kill after creation and after frozen outbox, restart with wrong key must fail, compare pre-send stored bytes with independent first signature, exit 73 after accept before ack, recover same event ID | Passed. Duplicate observed, both simulated paths received the event |
| Round trip | New HTTP calls read waiting task, save answer and receive completion on both paths | Passed. Two logical events for first task, four accepted deliveries, immutable result |
| Interoperability and rotation | tests/receiver.py independently recomputes Python HMAC over raw bytes, rejects changed body and bad signature, verifies header IDs, old and new signatures then single new signature | Passed. Local receiver bypasses production DNS/TLS through Rust test-only route |
| Faults | 429, 500, disconnect, timeout then acceptance while other consumer succeeds. Separate 410 and 413 with lock during response. Lock during scheduling, expired request | Passed. Five sends with same completion ID to failing path, two permanent failures with no repeat |
| Confidentiality | Scan disposable logs for generated token, encryption key, callback host, key prefix and synthetic result. Check SQLite for callback host | Passed for exercised inputs. No proof for arbitrary system or gateway logs |
| Effectiveness | python tests/mutations.py copies receiver into temporary directories and always accepts signatures or changes signed bytes | Both detected by receiver assertion. No survivor. Original python tests/e2e.py passed afterward |
| Supply chain | cargo audit 0.23.0, RustSec d1dd20eee77ca1ca60ed63d7bc9c0d1db691e284 | Initial unmaintained chrono warning RUSTSEC-2026-0543 resolved by switching to jiff. cargo audit --no-fetch rescanned 195 dependencies against 1662 advisories with no findings |
| Packaging | Compose non-root volume, readiness, restart, port isolation | Docker and Podman absent. Linux smoke job prepared, execution blocked |
| Hosted clients | Run A–G separately with post-turn client history and correlated DB evidence | No live access attempted |

cargo test reported 3 passed. Two are self-contained assertions. checks::isolated_server is the process entry for the Python suite and starts only under harness configuration. The E2E suite independently launches it. Evidence consists of reproducible checks and these observed summaries. No logs, keys or databases retained in Git.

## Review and limits

A separate fresh-context reviewer checked the source against the request and OpenAI guide. They identified terminal response loss on SQLite contention, attempts consumed with a wrong key, untrusted SDK logging, an ineffective wrong-echo fixture, thread errors, missing cross-owner checks and a nondeterministic outbox crash. Corrections retry busy acknowledgement persistence, validate encrypted rows on startup, restrict logs to application targets, send a well-formed incorrect echo, surface receiver errors, switch principals, race first insertion and gate test delivery explicitly. The implementer reran verification. The reviewer did not independently certify the revised code.

DNS pinning, certificate validation, gateway revocation and graceful Linux shutdown remain code-reviewed or inferred only. This is single-process lab software. A lost acknowledgement can duplicate a delivery. A long SQLite lock can stall processing. No observation here establishes real client approvals, timing or background execution. No external subscription, publication or production change.

| Status | Result | Basis |
|---|---|---|
| LOCAL_VERIFIED | PASS | Windows local server and isolated round trip above, excludes Docker |
| CHATGPT_EVENTS_DISCOVERED | NOT_TESTED | A pending |
| CHATGPT_SUBSCRIPTION_VERIFIED | NOT_TESTED | A pending |
| CHATGPT_ASYNC_EXECUTION_VERIFIED | NOT_TESTED | B pending |
| CHATGPT_ROUND_TRIP_VERIFIED | NOT_TESTED | C pending |
| CHATGPT_DOCUMENT_ACCESS_VERIFIED | NOT_TESTED | D pending |
| DOT_EVENTS_DISCOVERED | NOT_TESTED | A pending |
| DOT_SUBSCRIPTION_VERIFIED | NOT_TESTED | A pending |
| DOT_ASYNC_EXECUTION_VERIFIED | NOT_TESTED | B pending |
| DOT_ROUND_TRIP_VERIFIED | NOT_TESTED | C pending |
| DOT_DOCUMENT_ACCESS_VERIFIED | NOT_TESTED | D pending |
