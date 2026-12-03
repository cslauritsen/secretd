# Implementation decisions

Choices the specification left open, recorded as simply as possible.

## Workspace layout

- `secret-proto` holds the wire types (JSON-RPC, error codes, framing, sanitising)
  unconditionally. The server-only pieces (age store, configuration model, ACL
  evaluation, mlock helpers) live in the same crate behind the `server` feature so
  the client library does not pull in `age`, `toml` or `nix`. `secretd` and
  `secretctl` enable that feature.
- `age` 0.11 (stable API) is used for the store; `openidconnect` 4 for OIDC.

## Store (milestone 1)

- Plaintext format is JSON: `{"version":1,"secrets":{NAME:{"encoding":"utf8|base64","value":"..."}}}`.
  Values are held in `Zeroizing<String>`; the decrypted buffer is a `Zeroizing<Vec<u8>>`
  allocated with enough capacity that reading never reallocates (a realloc would leave
  an unzeroized copy behind).
- Text that is valid UTF-8 is stored as `utf8`, anything else as `base64`.
- Wrong passphrase (age header stanza fails) maps to `WrongPassphrase`; a payload that
  fails authentication, or any malformed plaintext, maps to `Corrupt`.
- New stores use age's default scrypt work factor (benchmarked to ~1s). `secretctl
  --work-factor N` overrides it (used by tests to stay fast).
- `unseal_one` takes `&mut Passphrase` and zeroizes it in place on every path, so the
  caller can verify zeroization. The passphrase and plaintext are `mlock`ed best effort.
- The daemon cannot compare config names against store contents at start-up because
  the names live inside the encrypted file and it must not need the passphrase. Instead
  `secretctl add` warns when a name has no `[[secret]]` entry, `secretctl list
  --check-store` compares both sides, and the daemon warns (logs) when an approved
  request names a secret absent from the store.
- Passphrase input for `secretctl`: no-echo prompt by default, or `--passphrase-file`
  (first line) for automation and tests. Secrets are never accepted as arguments.
  Values come from stdin (one trailing newline stripped) or `--file` (bytes verbatim).

## Configuration

- `socket_mode` is an integer written as a TOML octal literal (`0o660` or `0o666`).
- `allow_exes` entries must be absolute; if they exist they are canonicalised at load
  (so a symlinked `/usr/bin/foo` matches the resolved `/proc/<pid>/exe`), otherwise they
  are used verbatim with a warning.
- Giving both `allow_exes` and `allow_any_exe = true` is a configuration error.
- `approval.oidc.redirect_url` is optional and defaults to `<external_url>/auth/callback`.
- Config ownership check: owner must be root, the invoking user (euid) or the daemon user named
  by `daemon.user` in the file itself (not a hard-coded `secretd`), and the file must not be
  group/world writable. The file is opened once and the checks use that descriptor. Trusting the
  user named inside the file is circular by nature: the path must be one only the administrator can
  write (`/etc/secretd`); the check catches misconfigured ownership, it does not defend against a
  hostile `--config` path.
- Limits that make no sense at zero (`max_pending_*`, `max_conns_*`, `max_gets_per_uid_per_min`,
  `max_rejections_per_conn`, `admin_idle_timeout_secs`, the approval connection limits and timeouts)
  are rejected at load.
- `approval.oidc.issuer` must be `https://`. Plain `http://` is tolerated only for loopback hosts
  (the mock provider in the tests, local development) and then logs a warning.
- `daemon.socket_group` (optional) names the group that owns the client socket when `secretd` binds
  it itself; under socket activation the unit's `SocketGroup=` decides. Default in the packaging:
  the dedicated `secretd-clients`.
- Secret names are `[A-Za-z0-9._/-]+`, at most 256 bytes.

## Daemon core (milestone 2)

- Peer credentials: `PeerCredProvider` trait. The real provider uses tokio's
  `UnixStream::peer_cred`, which is a `getsockopt(SO_PEERCRED)` on Linux. Tests inject
  `StaticPeerCred`. `/proc` access is behind a `ProcReader` trait (real and in-memory
  implementations) so caller re-verification can be tested without real processes.
- Everything the daemon does is in the `secretd` library (`Core` + `server` + `runtime`);
  `main.rs` only wires it up. Integration tests run the library in-process on a temp
  socket instead of spawning the binary.
- A connection whose `/proc` lookup failed stays open (so `server.ping` works) but every
  `secret.get` is answered `NOT_FOUND` and `secret.list` is empty ("treated as denied").
- `secret.get` with a syntactically invalid name returns `INVALID_PARAMS`; valid-looking
  but unknown/forbidden names return `NOT_FOUND` with an identical error object.
- The per-uid attempt rate limit is checked before the ACL and applies to every name so
  a `RATE_LIMITED` reply never reveals ACL state. Pending caps / duplicate suppression are
  checked after the ACL (they can only be hit by callers that passed it, apart from the
  global cap, which is a documented minor side channel).
- `timeout_secs` is clamped to `[1, daemon.request_timeout_secs]`; absent means the maximum.
- `secret.list` and `secret.get` re-read `/proc/<pid>` when they arrive and compare exe and start
  time with the accept-time snapshot (see "Identity capture" below).
- The release response line is serialised straight into a pre-sized `Zeroizing<Vec<u8>>`
  so the value is not copied into ordinary heap buffers by the server.
- Notifications (no `id`) are ignored without a reply. One request per connection is in
  flight at a time; bytes pipelined while a request waits stay buffered for the next one.
  While waiting, the connection task watches the socket for EOF to cancel the request. EOF includes a half-close: a client that sends its request and then
  `shutdown(SHUT_WR)` (as one-shot netcat-style clients do) is indistinguishable from one that went away
  and the request is cancelled (approval URL: 410). Clients must keep the write half open until the
  answer arrives; `secret-client` does.
- Audit events, in the order they occur for a release: `request_received`, `notified`,
  `approve_attempt` (every passphrase submission, written *before* the passphrase is used, so it
  does not claim an approval that has not happened), `decrypt_failed` (wrong passphrase),
  `approved` (the passphrase opened the store), `released`. Further events: `denied`, `timeout`,
  `client_disconnected`, `notify_failed`, `caller_changed`, `acl_denied`, `rate_limited`,
  `aborted` (see below), `admin_action`. **Every** event carries an `outcome` (a per-event default
  from `audit::default_outcome`, overridden where more specific).
- `request_received` is only written for requests that passed the caller re-check, the attempt
  limiter and the ACL, i.e. requests that can reach the owner. Rejections anyone local can cause at
  will (`rate_limited`, `acl_denied`, `caller_changed`, and the HTTP failure/login limiters) go
  through a coalescer: the first event per (event, outcome, uid or ip) in a 60 s window is written
  in full, further ones only bump a counter that is written as one `summary: N further event(s)`
  line per window (flushed every 30 s and at shutdown). A write failure fails the request closed
  only for lines actually written. This caps the audit volume of a local flooder (previously ~5 MB/s
  of log). On top of that a client connection is closed after `limits.max_rejections_per_conn`
  (default 8) rejections that never reached the owner.
- `released` is audited by the request handler that is waiting for the client, after it received the
  value and before it is written to the socket; the approver is told "released" only after that
  audit succeeded (an ack channel). If the audit write fails the value is dropped and the client gets
  `INTERNAL`. If the client gave up first (timeout, disconnect, half-close), the approver's delivery
  fails: nothing is released, the audit shows `aborted` (`outcome: client_gone`) and the owner page /
  admin reply say "not released". The window between approve and delivery is the **whole unseal**
  (about a second of scrypt), not an instant, so this is a normal path rather than an edge case.
  A remaining, unavoidable edge: the value reached the handler and the `released` line was written,
  but the write to the client socket then fails (client died in that microsecond).
- How approve decides who wins against deny/timeout/disconnect: `approve` takes the request's reply
  sender out of the registry (the entry stays, marked busy, so caps and duplicate suppression keep
  counting it) for the whole unseal. `deny` of a busy request is refused (`Busy`, "approval in
  progress") instead of silently losing to the release. The waiting handler closes its end of the
  channel when its timeout or the disconnect fires, then checks once more for an already-sent
  outcome; whichever happens first wins, atomically. A wrong passphrase puts the sender back and
  clears busy; a request cancelled meanwhile is reported as gone. Concurrent approvals of the same
  request: the second gets `Busy`.
- Unsealing is serialised by a one-permit gate: one scrypt derivation needs 128 MiB x 2^(logN-17)
  (about 256 MiB at age's default), and `MemoryMax` in the unit is sized for one at a time.
  Maximum accepted work factor is 2^22 (`secret_proto::store::MAX_WORK_FACTOR`; it was 26 = 64 GiB),
  and `secretctl` refuses to write a store above it. Stores needing more than ~2^19 also need a
  larger `MemoryMax`.
- Audit-write failure policy, by action: anything that starts or advances an approval fails closed
  (`request_received`, `notified`, `approve_attempt`, `approved`, `released`, a recorded
  `decrypt_failed`: a wrong guess whose record cannot be written is not given a retry; `admin.approve`
  and `admin.pending` are refused with `INTERNAL`). Actions in the fail-safe direction proceed and
  report the gap: `denied` (the request is denied; the admin reply carries `warning`, the HTTP page
  says "not logged"), `caller_changed`, the acl re-check at release and `timeout` /
  `client_disconnected` (the request ends anyway; the failure is logged to stderr by `Core::audit`).
- The audit file is opened `O_APPEND|O_NOFOLLOW` with mode 0640 and `fchmod`ed to 0640 after every
  open, because `UMask=0077` in the unit would otherwise create it 0600 (and an existing file keeps
  whatever mode it had). Each event is serialised to one buffer and written with a single `write_all`.
  SIGHUP reopens the file (log rotation: rename, then `systemctl reload secretd`); if the reopen fails
  the old handle stays in use.
- Identity capture: the accept loop reads `SO_PEERCRED` and `/proc/<pid>/{exe,cmdline,stat}` inline,
  as the first thing it does with a new connection, before the handler task is spawned, before the
  connection caps are consulted and before any NSS user-name lookup (that is deferred into the task).
  When `secret.get`/`secret.list` arrives `/proc/<pid>` is re-read; a different exe or start time, or
  a vanished process, is answered with `CALLER_CHANGED` (`secret.list`: empty list) and audited
  (`caller_changed`, outcome `at_request`). With `SO_PEERPIDFD` (Linux 6.5+) the daemon also keeps a
  pidfd per connection and checks it still refers to a live process, which closes pid reuse beyond the
  start-time comparison; the pidfd is ignored if `/proc/self/fdinfo` shows a different pid than
  `SO_PEERCRED` (pid namespaces), and on older kernels the code falls back to `/proc` only.
  **This does not make exe pinning a boundary:** a same-uid process can `connect()`, `fork()` and
  have the parent `exec` an allowed binary before the daemon reads `/proc`; the snapshot then shows the
  allowed exe while the child holds the socket. Owner approval of each request is the real gate.
- The approval listener has its own accept loop (hyper-util on top of the axum `Router`): a
  connection semaphore (`approval.max_connections`, default 64; extra connections are closed at accept),
  hyper's header-read timeout (`header_read_timeout_secs`, 10; also bounds idle keep-alive), a
  per-request timeout around the whole handler stack including body reads (`request_timeout_secs`, 30,
  answers 408; it must exceed one unseal, because a timeout cancels an approval that is in flight and
  the request then ends as an error rather than a release) and a connection lifetime cap of 10x that.
  The tower-http `TimeoutLayer` was not added as a dependency: a `tokio::time::timeout` in the existing
  middleware does the same.
- `/auth/login`: each start is counted per source IP (`approval.max_login_starts_per_min`, 10) before
  the upstream discovery call. Login state is bounded globally (1000) and per IP (5); at a bound the
  oldest entry (per IP, then overall) is evicted instead of answering 503, so a flooder can only expire
  its own and the globally oldest pending logins.
- `Host` matching compares canonical forms: lower case, IPv6 literals parsed and re-rendered (any
  zero-compression or case matches), trailing dot and the default port 443 dropped. Anything that does
  not parse is a 400.
- Admin socket: idle timeout is `limits.admin_idle_timeout_secs` (default 600) instead of a fixed
  120 s, because `secretctl approve` keeps the connection open while the operator types a passphrase.
- `sanitize::clean` replaces everything in the Unicode general categories Cc, Cf, Cn, Co, Cs, Zl, Zp and
  Zs (except the ASCII space), using the `unicode-general-category` crate, plus code points that render
  blank or change rendering although they are not in those categories: tag characters U+E0000-E007F,
  variation selectors (U+FE00-FE0F, U+E0100-E01EF), U+180B-180F (includes U+180E), U+FFF9-FFFB, U+2800,
  U+3164, U+FFA0, U+115F/1160, U+17B4/17B5, U+034F. Characters unassigned in the crate's Unicode version
  are replaced too (safe direction). Zero-width-joiner emoji sequences are therefore flattened.
- `secretctl` run as root writes the store as root; it then chowns the file to `daemon.user` (and says
  so) so the unprivileged daemon can read it, or warns if the config/user cannot be resolved. The
  supported way is `sudo -u secretd secretctl ...`; the admin commands (`pending|approve|deny`) need
  uid 0 because of the admin socket.
- `--passphrase-file` (secretctl) is for automation and tests only: it leaves the passphrase in a file.
  Interactive use should rely on the no-echo prompt.
- Process start: sockets are bound (or inherited via `LISTEN_FDS`, matched by
  `LISTEN_FDNAMES` `secretd`/`admin`, else fd 3 is the client socket) while privileged, then
  root is dropped to `daemon.user`, then the audit log is opened. Config reload (SIGHUP)
  swaps ACLs, limits and timeouts; listen addresses, notifier and OIDC settings need a restart.

## Notification, approval endpoint, admin socket (milestone 3)

- ntfy: `POST <url>` with `Title` (ASCII-only), `Priority` (config, default `high`),
  `Tags: lock`, `Click` (approval URL) and optional `Authorization: Bearer <token from
  auth_token_file>`. The plain-text body lists secret, request id, caller, exe, cmdline, the
  client reason (labelled untrusted), expiry and the approval URL. Retries: `attempts` (default
  3) with exponential backoff starting at `backoff_ms` (default 500 ms). Non-2xx counts as failure.
  Errors are logged with `without_url()` so topic URLs do not reach logs.
- Webhook: JSON body (same fields, `reason_source` marks the reason as untrusted) with
  `X-Secretd-Signature: sha256=<hex HMAC-SHA256>` when `hmac_secret_file` is configured.
- Approval server: axum 0.8 on plain HTTP; `Host` must equal the host (and port, if any) of
  `external_url` for every route except `/healthz`. Cookies use the `__Host-` prefix, always
  `Secure; HttpOnly; SameSite=Lax; Path=/`, independent of the incoming scheme.
- Source IP: `X-Forwarded-For` is honoured only when the TCP peer is in `trusted_proxies`; the
  header is walked from the right skipping trusted proxies, so leading (spoofable) entries are
  ignored.
- Failed-attempt limiter: 5 per minute per source IP (configurable via
  `approval.max_failed_attempts_per_min`) then 429 + `Retry-After`. Counted failures: unknown
  or expired request id, bad approval token, bad CSRF, wrong passphrase, failed/forbidden OIDC
  callbacks.
- Unknown, expired, cancelled and already-resolved request URLs all return 410 Gone (so they are
  indistinguishable); a wrong token for a live request returns a generic 403.
- Token handling: the approval token lives only in memory and in the push message; it is not in
  the audit log. It is compared in constant time (`subtle`) before the OIDC redirect, so the
  login flow is only started for URLs that carry a valid token. It travels through the login
  redirect as a validated `next` parameter (strict `/approve/<32 hex>?t=<token chars>` format; any
  other value is rejected, so there is no open redirect).
- CSRF token: `HMAC-SHA256(per-process random key, "csrf|<session id>|<request id>")`, issued by
  the GET and verified on POST; stateless.
- OIDC: discovery and JWKS are fetched lazily on first login, cached for 1 h and refreshed once
  (at most every 30 s) after a failed verification to survive key rotation. Login state
  (PKCE verifier, nonce, `next`) is server-side, single-use, 10 min TTL, bound to the browser by a
  login cookie equal to `state`. Access/refresh tokens are dropped immediately after the ID token
  is extracted. `amr`, if present, is written to the audit log (`detail`) and never trusted.
- Auth outcomes are audited as `admin_action` with `outcome` `oidc_login` / `oidc_rejected` /
  `bad_approval_token` / `bad_csrf` (the spec's event list has no dedicated auth events).
- The passphrase arrives in a form body; the HTTP stack makes short-lived copies that are not
  zeroized (the copy handed to the store is). This is a known gap.
- Admin socket: JSON-RPC (`admin.pending`, `admin.approve`, `admin.deny`); each call is audited as
  `admin_action`. `secretctl approve` re-prompts on wrong passphrase when interactive, and
  makes a single attempt with `--passphrase-file`.
- Tests use RSA key pairs committed under `crates/secretd/tests/common/keys/` that exist only for
  the mock OIDC provider; they protect nothing.

## Limits, audit, re-verification (milestone 4)

- Rate-limit windows use a sliding 60 s window of attempt timestamps per uid (tokio `Instant`,
  so tests can use paused time). Every `secret.get` that reaches the limiter counts, including
  ones that later fail the ACL.
- Connection caps are enforced after the identity snapshot (which is taken first, see below): an
  over-cap connection receives one `RATE_LIMITED` error line (id `null`) and is closed. The idle timeout only applies while no
  request is in flight, so a request waiting for approval is not dropped.
- Caller re-verification at release compares `/proc/<pid>/exe` and the stat start time with the
  values captured at connect, then re-checks the ACL against the *current* config (so a SIGHUP
  that removes access also stops requests that are already pending; the client sees `NOT_FOUND`).
- Audit writes to the local file are synchronous with a per-write flush (no fsync per event, to keep
  approvals quick); a write error fails the request closed with `INTERNAL` (see the policy below).
  Remote sinks and the hash chain are described in "Audit hash chain and sinks" below.
- Besides the in-process tests, `tests/binary.rs` starts the real `secretd` binary (real sockets,
  real `SO_PEERCRED` and `/proc`) with `daemon.user = "root"`, which makes the privilege drop a
  no-op so the test also works as an unprivileged user.

## Client library and CLI (milestone 5)

- `secret-client` is synchronous. Responses are read into zeroizing buffers (no `BufReader`
  copy) and the value is parsed straight into a `Zeroizing<String>`; `SecretValue` zeroizes on
  drop and its `Debug` prints only the length. An async API was not added (optional in the spec).
- `secret` socket path: `--socket`, else `$SECRETD_SOCKET`, else `/run/secretd/secretd.sock`.
- `secret get` always prints "waiting for owner approval..." to stderr; a trailing newline is
  added only when stdout is a terminal. Exit codes follow the spec; `CALLER_CHANGED`,
  `DECRYPT_FAILED`, `INTERNAL` and connection errors all exit 1.
- `inject` tokens: whitespace inside the braces is spaces and tabs only. A single backslash
  immediately before a well-formed token escapes it (`\\{{ secret:A }}` therefore yields a
  literal backslash followed by the literal token, because
  only the last backslash escapes). Malformed tokens pass through unchanged.
- `inject` reads the whole template into memory (limit 64 MiB), requests each distinct name once
  and sequentially over one connection, buffers the output, and writes it only after every lookup
  succeeded. A template without tokens never contacts the daemon. Default `--reason` is
  `secret inject`.
- `-o FILE`: checked for existence *before* any approval is requested; created with mode 0600 via
  `create_new`; with `--force` it is written to a 0600 temp file in the same directory and renamed.
- The `secret` crate's integration tests run the real binary against the in-process daemon core
  with the real `SO_PEERCRED`/`/proc` providers (ACL pins the binary's own path and uid).

## Packaging and hardening (milestone 6)

- Two socket units: `secretd.socket` (client socket, `FileDescriptorName=secretd`, 0660
  `secretd:secretd-clients`; the dedicated group is created by `sysusers.d`, the `secretd` user is not a
  member and the `secretd` group, which can read `/etc/secretd`, is deliberately not used) and `secretd-admin.socket` (`FileDescriptorName=admin`, 0600 root). The
  service lists both in `Sockets=`; `secretd` maps inherited descriptors by `LISTEN_FDNAMES`.
  `tmpfiles.d` creates `/run/secretd` (0755, `secretd:secretd`), `sysusers.d` the user.
- `CapabilityBoundingSet=CAP_SYS_PTRACE` + `AmbientCapabilities=CAP_SYS_PTRACE` instead of the
  spec's empty bounding set: reading another uid's `/proc/<pid>/exe` needs it (verified
  experimentally; details in `docs/HARDENING.md`).
- Under systemd the service starts as `User=secretd`, so the daemon's own privilege drop is a no-op;
  when started as root outside systemd it binds sockets, then drops to `daemon.user`.
- `rust-version` is not declared (unverified MSRV); the code is developed and tested on stable 1.97.
- CI (`.github/workflows/ci.yml`) runs fmt, clippy, tests, the gated multi-uid test as root, and
  `cargo audit` via `rustsec/audit-check`. `cargo deny` is not configured.
- The multi-uid `SO_PEERCRED` test is gated behind `SECRETD_TEST_MULTIUID=1` (needs root and
  `setpriv`); everything else covers uid logic through the injectable peer-credential provider.
- The unit adds `LimitNOFILE=1024` (two descriptors per client connection: socket and pidfd, plus the
  approval connections; the daemon warns at start if the limit is below `2*max_conns_total +
  approval.max_connections + 64`), `LimitMEMLOCK=32M`, `MemoryMax=1G`, `MemorySwapMax=0`,
  `TasksMax=64` (the runtime is built with 4 workers and at most 8 blocking threads) and the explicit
  `SystemCallFilter=~ptrace process_vm_readv process_vm_writev pidfd_getfd`.
- Credential files (`oidc-client-secret`, ntfy token, webhook key) are `secretd:secretd 0400`, not
  `root:secretd 0640`: the socket group is a different group, but the daemon's own group can read
  `/etc/secretd`, so nothing but the daemon user should be able to read secrets there. systemd
  `LoadCredential=` is an alternative. `secretctl check-config` warns when a credential file is
  readable by the client socket group.

## Audit hash chain and sinks

Threat model: root on the secretd host can edit, truncate or delete local files, the audit log
included. The local hash chain makes *careless* edits visible; the trust anchor is a receiver on
another machine that keeps its own copy. This gives tamper evidence and detection. It does not stop a
live root attacker who is already holding an unsealed secret (see `HARDENING.md`).

- **Chain format.** Every line written by `Audit` ends with `"seq":N,"prev":"<hex>"`: `seq` is a
  monotonic `u64` starting at 1, `prev` is the hex SHA-256 of the previous line's exact bytes without
  the trailing newline (64 zeros for the first line of a new chain). The fields are serialised last,
  so with no `[audit]` section a line is byte-for-byte today's line plus these two fields; existing
  readers that ignore unknown fields keep working. Lines stay single-write JSONL. Shared code (hashing,
  HMAC, verification, comparison) is `secret_proto::auditchain` behind the `audit` feature.
- **One lock, one order.** `Audit::submit` serialises the line, writes the file and offers the line to
  every other sink under one `std::sync::Mutex` (the chain head). `seq` order is therefore file order
  and the order in which every sink sees lines. A `seq` is consumed even when the file write fails: the
  line may still reach a remote sink, and the missing local line then shows as a gap in `audit-verify`
  instead of disappearing silently.
- **Head recovery.** On open the head comes from the last line of the file (the tail is read, at most
  1 MiB). A last line without chain fields (torn write, legacy line) supplies the hash; `seq` continues
  from the last line that has one. A file that does not end in a newline gets one prepended to the next
  line (still one write). A missing or empty file falls back to `<audit_log>.1` (rotated, then restarted
  before anything was logged); with neither, a new chain starts at genesis, which a receiver reports as
  a `rewind`. SIGHUP reopen keeps the head in memory, so the first line of the new file carries the hash
  of the last line of the rotated one; the chain lock is held across the swap. Compressed rotations
  (`.1.gz`) are not read: rotate with `delaycompress` or keep `.1` uncompressed.
- **Sinks.** `AuditSink` trait with `submit` (called under the chain lock; must not block: local
  writes or a non-blocking enqueue only) and `reopen`. Implementations: `FileSink` (the existing
  file), `RemoteSink` (acknowledged HTTPS), `AlertSink` (fire-and-forget webhook). Config: optional
  `[audit]` with `[audit.file] required` (default true), `[[audit.remote]]` (`required` has no default
  and must be written) and `[[audit.alert]]` (never required). `daemon.audit_log` stays the file path.
  `file.required = false` is allowed (the remote copy then decides) and draws a warning when no remote
  sink is required either.
- **Remote wire format.** `POST` of `{"records":[{"seq","prev","hash","line"}...],"head":{"seq","hash"},
  "declared_gaps":[[a,b]...]}` with `X-Secretd-Signature: sha256=<HMAC-SHA256(key, body)>`; `line` is
  the exact local line, `head` the local chain head when the batch left. The receiver answers 2xx with
  `{"seq","hash"}` of the last record it stored and `X-Secretd-Signature` = HMAC over
  `"secretd-audit-ack\n" || body` (domain separated, so a signed request can never be reflected as an
  ack). A required line counts as recorded only after an ack whose signature verifies and whose seq and
  hash equal the batch's last record. Redirects are disabled, the ack body is capped at 64 KiB, per-
  attempt timeout, retries with exponential backoff, as for the notifier. Deviation from "one POST per
  event": the sender drains what is queued (up to `max_batch`) into one POST. With an idle queue that
  is one line per POST; under load it keeps head-of-line delay for an approval to one round trip.
- **Bounding.** One background sender task per remote sink: at most one request in flight and at most
  `queue_size` lines waiting. `submit` uses `try_send`: a best-effort line that does not fit is dropped,
  and the next delivery declares the skipped range (`declared_gaps`); a line whose caller needs an ack
  fails immediately (fail closed). A batch that is not acknowledged after all attempts is given up and
  declared in the next delivery. The receiver flags declared gaps too (as `declared_gap`, distinct from
  a silent `gap`).
- **The sync/async split (decision).** `Audit::log` used to be synchronous and is called under std
  mutexes; an ack is asynchronous. Chosen design: writing stays synchronous and cheap (`submit` returns
  a `Ticket`), waiting is separate (`Ticket::wait().await`, bounded by the sink's `ack_timeout_secs`),
  and it is only ever done after every std guard has been released (clippy's `await_holding_lock` is
  part of `-D warnings`). `Core` exposes three paths:
  - `Core::audit(..).await` (acked): `request_received`, `notified`, `approve_attempt`, `approved`,
    `released`, a recorded `decrypt_failed` (retry/final), `denied`, `timeout`, and `admin_action` for
    `admin.approve`/`admin.pending`. These are exactly the call sites whose result changes what happens.
  - `Core::audit_nowait` (written and queued, result = file plus "could the required queue take it"):
    events whose result was already ignored (`client_disconnected`, `notify_failed`, `caller_changed` at
    release, the ACL re-check, `aborted`, `decrypt_failed` for `not_in_store`/`store_error`,
    `admin_action` for `admin.deny`), and the HTTP-side `admin_action` events, which can be caused
    without authentication and must not hold an approval-listener connection while a sink is slow.
  - best effort: `audit_coalesced` and summary flushes. The file result is returned as before
    (fail closed only for lines actually written); remote sinks never fail or slow them.
- **Policy unchanged.** The per-action audit-write failure policy above is untouched; a required
  sink's failure is fed into the same result the file write already produced. Where a file failure
  fails the request, an unacknowledged required line does too (`request_received` -> `INTERNAL`, no
  notification; `approve_attempt`/`approved` -> `Internal`, nothing released; `released` -> the value
  is dropped and the owner is told "not released"; a `decrypt_failed` without ack grants no retry;
  `admin.approve`/`admin.pending` refused). Where it proceeds (denied, timeout, disconnect, caller
  change) it still proceeds and reports the gap as before: `DeniedUnaudited`, a `timeout` that turns
  into `INTERNAL` (as for a dead file), stderr.
- **Ordering and the `released` ack channel.** Audit order is unchanged: lines are chained in the order
  the code produces them, and each awaited line is confirmed before the next step runs (the owner still
  cannot act before `notified` is recorded, now including its remote ack). `released` is still audited
  by the waiting request handler, which awaits the (now possibly remote) confirmation and only then
  answers the approver's ack channel; the approver waits one round trip longer. `deny` became `async`:
  the `denied` line is written and queued, the client is told, and only then are acks awaited, so a
  slow sink never delays the denial itself.
- **Alert sink.** `[[audit.alert]]`: for the configured events (default `released` and
  `decrypt_failed`, i.e. a failed approval attempt) a JSON body `{"kind","title","event","seq","record"}`
  is POSTed with the same signature header. `title` is a one-line summary for a phone notification built
  only from audit fields. Bounded queue, retries, no ack; never required. No MQTT, no new dependencies.
- **Reference receiver** (`secret-audit-receiver`, lib + bin, axum on plain HTTP behind a TLS proxy
  like the approval endpoint). It verifies the HMAC, each record's hash and its `seq`/`prev` fields,
  checks continuity against the last record it stored (recovered from its own log on start), appends
  records and anomaly entries to its own JSONL file, `fsync`s, then acks. Anomalies (`gap`,
  `declared_gap`, `chain_mismatch`, `rewind`, `head_behind`) never prevent storage; they are logged to
  stderr, passed to `--alert-cmd`, and with `--exit-on-anomaly` the receiver exits with status 2 before
  acking (so required sinks fail closed until someone looks). A delivery that is unsigned or
  internally inconsistent is rejected (401/400) and nothing is stored. Because the HMAC key is on the
  secretd host, root there can forge deliveries and verify acks; it cannot rewrite what the receiver
  already stored, and anything it sends later must continue from the receiver's last seq and hash or
  show up as a gap, mismatch or rewind. That is what makes tampering detectable.
- **`secretctl audit-verify FILE... [--receiver-log FILE]`.** Files oldest first. Reports unparseable
  lines, unchained lines inside the chain, seq gaps, rewinds (reordering, duplicates, restarts) and
  `prev` mismatches; lines before the chain started (older secretd) are accepted as a legacy prefix.
  The last line has no successor, so altering it is only visible against the receiver. With a
  receiver log it lists seqs altered locally, missing locally (removed, or the local write failed),
  present locally but never received (declared gap, outage, or forged) and the receiver's own anomaly
  entries; receiver entries older than the local file count as rotated away. Exit status 1 on any
  finding.
- **Config checks.** Sink URLs must be http(s); plain http to a non-loopback host is a warning (the
  HMAC still protects integrity, not confidentiality). `check-config` treats sink keys like the other
  credential files (warns when readable by the client socket group or by group/others) and warns when
  no remote sink exists. The config warns when `3 x ack_timeout_secs + 5 s` exceeds
  `approval.request_timeout_secs` (an HTTP approval can wait for three acks).

