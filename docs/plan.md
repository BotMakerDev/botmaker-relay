# Pilot relay Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A phone reaches a PC's Pilot through `pilot.botmakerhub.com` with no Tailscale and nothing installed on
the PC, end-to-end encrypted, and a closed Android app is woken by FCM when a run asks a question; the relay is the
default transport.

**Architecture:** A new program, `botmaker-relay` (Java 25, Jetty 12, Postgres), pairs a PC's sockets with phones'
sockets and copies encrypted frames it cannot read. Core gets `RelayTransport`, a bridge that decrypts each phone's
frames into an ordinary local socket to its own `PilotServer`, which does not change. The phone app gets a relay
socket that encrypts, relay links, and FCM registration. The Pi runs Postgres and the relay behind Caddy's public
listener (homelab repo).

**Tech Stack:** Java 25, Jetty 12.1.14 (`jetty-websocket-jetty-server`, `-client`), pgjdbc, Jackson, JDK crypto
(HKDF built from `javax.crypto.Mac`, AES/GCM), Google auth library for FCM HTTP v1, JUnit 5, Testcontainers
(Postgres); TypeScript, Web Crypto, vitest, `@capacitor/push-notifications` 6; Docker, Ansible.

**Spec:** `docs/superpowers/specs/2026-12-20-pilot-relay-design.md`

## Global Constraints

- Relay base address: `https://pilot.botmakerhub.com`; core reads an override from the system property
  `botmaker.pilot.relay` (tests, a VPS).
- Pairing link: `https://pilot.botmakerhub.com/p/<pcId>#t=<token>&k=<key>`; `t` and `k` only in the fragment.
- `pcId`: 128 random bits, base32 lowercase, no padding (26 chars). `pcSecret` and relay key: 256 random bits,
  base64url, no padding. The relay stores `SHA-256(pcSecret)` only.
- Socket paths: `POST /relay/register`, `GET /relay/pc` (control), `GET /relay/pc/{connId}` (data),
  `GET /relay/phone/{pcId}`, `GET /p/{pcId}` (web app), `GET /health`. PC sockets send
  `Authorization: Bearer <pcSecret>` and `X-Pc-Id: <pcId>`.
- Frames: on data sockets, **binary frames are ciphertext**, forwarded unread; **text frames are relay messages**
  (JSON with `"type"`), never forwarded. Inside the ciphertext, byte 0 says text (0) or binary (1).
- Relay messages (versioned `"v":1`): relay→PC `incoming{connId}`, `replaced`; PC→relay `paired{connId}`,
  `refused{connId}`, `wake`; relay→phone `offline`, `busy`, `paired`; phone→relay `register-push{token}`.
- Crypto: HKDF-SHA256(ikm = relay key, salt = phoneSalt‖pcSalt, 16 random bytes each, sent in the clear as the
  first text messages `hello{salt}`; info `"botmaker-relay v1 phone->pc"` / `"… pc->phone"`), 32-byte keys,
  AES-256-GCM, 12-byte nonce = 4 zero bytes ‖ 8-byte big-endian counter from 0 per direction. A frame that fails
  to decrypt ends the connection.
- Caps: ≤ 4 phones per `pcId`; ~3 Mbit/s per data socket (PC→phone); 150 Mbit/s total (env `RELAY_TOTAL_MBIT`);
  `wake` ≤ 1 a minute per PC; PCs unseen 90 days deleted; JPEG over the relay 3 fps.
- FCM text, fixed: title `BotMaker Pilot`, body `A run is waiting for you.`. No other content.
- Copy: `This PC is offline.`, `The relay is busy; try again later.`, `The pairing changed: scan the code again.`
- Default transport `RELAY`; a saved choice is kept; never switch transport by itself.
- No secret in a repo, a log or chat: the FCM service-account key and the Postgres password are typed by the user
  on the host (`.env`, mode 600). Licence header `PolyForm-Noncommercial-1.0.0` like core.

## Review Focus

- A core that restarts while phones are connected: phones see the socket close, then reconnect to the same link and
  work (Task 4 test `pcReconnectsAndPhoneReconnects`).
- Two cores with the same `pcId` (copied preferences): the newer control socket wins, the older gets `replaced`
  and stops retrying (Task 4 `secondControlSocketReplacesFirst`, Task 10 `replacedStopsReconnecting`).
- A phone holding an old key after a token reset: it gets `The pairing changed: scan the code again.`, not a
  spinner (Task 10 `wrongKeyIsRefused`, Task 13 `refusedShowsPairingChanged`).
- Idle sockets cut by Cloudflare at 100 s: PC and phone ping every 30 s (Task 4 `idleSocketSurvivesPings` with a
  short idle timeout).
- H.264 keyframes larger than Jetty's default message size: max binary message 4 MiB on every socket (Task 4
  `largeFramePasses`).

---

## Part 1 — the relay (`botmaker-relay`, a new submodule)

### Task 1: Module, config, health

**Files:**
- Create: `botmaker-relay/pom.xml`, `botmaker-relay/src/main/java/com/botmaker/relay/{RelayMain,RelayConfig,RelayServer}.java`
- Modify: umbrella `pom.xml` (`<module>botmaker-relay</module>` after `botmaker-core`), `.gitmodules`, `sluice.yml`
- Test: `botmaker-relay/src/test/java/com/botmaker/relay/RelayServerTest.java`

**Interfaces:**
- Produces: `record RelayConfig(int port, String databaseUrl, String databaseUser, Path databasePasswordFile, Path fcmKeyFile, int totalMbit, String trustedProxy)` with `static RelayConfig fromEnv(Map<String,String>)` (`RELAY_PORT` default 8095, `RELAY_DB_URL`, `RELAY_DB_USER`, `RELAY_DB_PASSWORD_FILE`, `RELAY_FCM_KEY_FILE` optional, `RELAY_TOTAL_MBIT` 150, `RELAY_TRUSTED_PROXY` `127.0.0.1`); `RelayServer(RelayConfig, Store, PushSender)` with `start()`, `port()`, `close()`.

- [ ] **Step 1 (user):** create the GitHub repo `BotMakerDev/botmaker-relay` (private until first release) and add it as a submodule. Confirm with the user before creating it.
- [ ] **Step 2: Failing test** `healthAnswersOk`: start on port 0 with an in-memory store; `GET /health` → 200, body `{"ok":true,"v":1}`. `fromEnvAppliesDefaults`: empty map but DB vars → port 8095, totalMbit 150.
- [ ] **Step 3:** run `mvn -pl botmaker-relay test` → FAIL (no class).
- [ ] **Step 4:** implement; Jetty binds `127.0.0.1` only; logs one JSON line per socket event to stdout.
- [ ] **Step 5:** tests pass; commit `relay: module, config from env, /health`.

### Task 2: Store (Postgres) and registration

**Files:**
- Create: `.../relay/store/{Store,PostgresStore,MemoryStore}.java`, `src/main/resources/schema-v1.sql`, `.../relay/Ids.java`, `.../relay/RegisterHandler.java`
- Test: `.../store/PostgresStoreTest.java` (Testcontainers `postgres:17`), `.../RegisterHandlerTest.java`

**Interfaces:**
- Produces: `interface Store { void addPc(String pcId, byte[] secretHash); boolean checkPc(String pcId, byte[] secretHash); void seen(String pcId); void addPushTarget(String pcId, String fcmToken); List<String> pushTargets(String pcId); void removePushTarget(String fcmToken); void removePushTargets(String pcId); int deleteUnseenSince(Instant cutoff); }`; `Ids.pcId()`, `Ids.secret()`, `Ids.hash(String secret) → byte[]`.
- Schema `pilot.pcs(pc_id text pk, secret_hash bytea, created timestamptz, last_seen timestamptz)`, `pilot.push_targets(fcm_token text pk, pc_id text references pilot.pcs on delete cascade, created, last_seen)`; applied at start if absent (`create schema if not exists`).

- [ ] **Step 1: Failing tests** `registerReturnsIdAndSecret` (POST → 200, `pcId` 26 chars, `pcSecret` 43 chars; store holds the hash, not the secret), `registerIsRateLimited` (6th POST in an hour from one IP → 429), `postgresRoundTrip` (add, check right and wrong secret, push targets, cascade on delete), `deleteUnseen90Days`.
- [ ] **Step 2:** run → FAIL.
- [ ] **Step 3:** implement; client IP is `X-Forwarded-For`'s last hop only when the peer is `RELAY_TRUSTED_PROXY`, else the peer.
- [ ] **Step 4:** pass; daily cleanup task calls `deleteUnseenSince(now − 90 d)`; commit `relay: Postgres store, PC registration`.

### Task 3: Relay messages

**Files:** Create `.../relay/RelayMessage.java` (sealed interface + records, Jackson); Test `RelayMessageTest.java`

**Interfaces:**
- Produces: `sealed interface RelayMessage` with `Incoming(String connId)`, `Replaced()`, `Paired(String connId)` (connId empty toward the phone), `Refused(String connId)`, `Wake()`, `Offline()`, `Busy()`, `RegisterPush(String token)`, `Hello(String salt)`; `static Optional<RelayMessage> parse(String json)` (unknown type or `v` ≠ 1 → empty), `String json()`.
- Golden file `src/test/resources/relay-messages-golden.json`, copied to `botmaker-pilot/web/src/relay-golden.json` in Task 13; both tests read it.

- [ ] Steps: failing round-trip test over the golden file → implement → pass → commit `relay: versioned relay messages`.

### Task 4: Pairing and the pipe

**Files:** Create `.../relay/{PcLink,PhoneSocket,DataSocket,Pairings}.java`; Test `PairingsTest.java` (fake PC and phone with Jetty's WebSocket client)

**Interfaces:**
- Consumes: `Store.checkPc`, `RelayMessage`.
- Produces: `Pairings` keyed by `pcId`: one `PcLink` (control socket), ≤ 4 phone sockets; `connId` 128 random bits.

- [ ] **Step 1: Failing tests:**
  - `phoneReachesPc`: phone opens `/relay/phone/{pcId}` → PC control gets `incoming{connId}` → PC opens `/relay/pc/{connId}` → binary frames both ways arrive byte-identical; text frames are not forwarded.
  - `offlinePcAnswersOffline`: no control socket → phone gets `offline`, then close.
  - `badSecretRejected`: control socket with a wrong secret → 401 at upgrade.
  - `fifthPhoneRefused`: with 4 phones open, the 5th gets `busy`.
  - `dataSocketTimeout`: PC never opens the data socket → phone closed after 10 s (5 s in test config).
  - `secondControlSocketReplacesFirst`: second control for the same `pcId` → first gets `replaced`, then close.
  - `pcReconnectsAndPhoneReconnects`, `idleSocketSurvivesPings`, `largeFramePasses` (4 MiB binary).
  - `refusedCountsAgainstIp`: PC sends `refused` 5 times for one IP → that IP's next phone socket is 429 for 10 min.
  - `pairedRelayedToPhone`: PC sends `paired{connId}` → that phone gets `paired`.
- [ ] **Step 2:** run → FAIL.
- [ ] **Step 3:** implement; max binary/text message 4 MiB; idle timeout 120 s; phone sockets per IP ≤ 30/min.
- [ ] **Step 4:** pass; commit `relay: pair PC and phone sockets, pipe frames unread`.

### Task 5: Bandwidth caps

**Files:** Create `.../relay/Throttle.java`; Modify `DataSocket.java`; Test `ThrottleTest.java`, `PairingsTest.java`

**Interfaces:** `Throttle(long bytesPerSecond, Clock)` with `long delayNanos(int bytes)`; one per data socket (PC→phone, 3 Mbit/s = 375 000 B/s, burst 1 s), one global (`totalMbit`).

- [ ] **Step 1: Failing tests:** `throttleDelaysPastRate` (fake clock); `pcFasterThanCapIsSlowed` (PC pushes 2 MB at once → phone receives it no faster than ~375 kB/s, ±20 %); `totalCapAnswersBusy` (total cap 1 Mbit/s, one socket saturating → new phone gets `busy`).
- [ ] **Step 2:** FAIL. **Step 3:** implement by not demanding the next PC frame until the delay passes (Jetty 12 `demand()`), so backpressure reaches core's `SendQueue`. **Step 4:** pass; commit `relay: per-socket and total bandwidth caps`.

### Task 6: Push

**Files:** Create `.../relay/push/{PushSender,FcmSender,NoPush}.java`, `.../relay/Waker.java`; Modify `PhoneSocket.java`, `PcLink.java`; Test `WakerTest.java`, `FcmSenderTest.java` (fake HTTP server)

**Interfaces:** `interface PushSender { Result send(String fcmToken); enum Result { SENT, GONE, FAILED } }`; `FcmSender(Path serviceAccountKey, HttpClient)` posts HTTP v1 `messages:send` with `notification{title,body}` fixed per Global Constraints, `android.priority=high`; `NoPush` when `RELAY_FCM_KEY_FILE` is unset (logged once).

- [ ] **Step 1: Failing tests:** `registerOnlyAfterPaired` (`register-push` before `paired` ignored; after → stored); `wakeSendsToEveryTarget`; `wakeAtMostOncePerMinute`; `goneTokenDeleted` (`GONE` → `removePushTarget`); `fcmBodyHasNoContent` (the posted JSON has exactly the fixed title and body, no `data`).
- [ ] **Step 2–4:** FAIL → implement → pass; commit `relay: FCM wake for paired phones`.

### Task 7: Web app, image, release

**Files:** Create `.../relay/WebApp.java`, `botmaker-relay/Dockerfile` or Jib config in the pom, `.github/workflows/image.yml` in the relay repo; Test `WebAppTest.java`

- [ ] **Step 1: Failing test** `servesPilotWebApp`: `GET /p/<pcId>` → 200 `text/html` with the Pilot `index.html`; assets under `/p/assets/…`; unknown path → 404; no directory listing.
- [ ] **Step 2–4:** the build copies `botmaker-pilot/web/dist` of the pinned Pilot release into the jar's resources; implement; pass.
- [ ] **Step 5:** image `ghcr.io/botmakerdev/botmaker-relay:<version>`, `linux/arm64` and `linux/amd64`, non-root user, `RELAY_*` env only. Verify: `docker run --rm -e RELAY_DB_URL=… image` with a throwaway Postgres → `/health` 200.
- [ ] **Step 6:** commit `relay: serves the Pilot web app; multi-arch image`.

## Part 2 — core

### Task 8: Relay crypto (shared vectors)

**Files:** Create `botmaker-core/.../pilot/transport/relay/RelayCrypto.java`, `src/test/resources/relay-crypto-golden.json`; Test `RelayCryptoTest.java`

**Interfaces:** `final class RelayCrypto { static RelayCrypto pcSide(byte[] key, byte[] phoneSalt, byte[] pcSalt); static RelayCrypto phoneSide(...); byte[] seal(byte kind, byte[] payload); Opened open(byte[] frame) /* throws on failure */; record Opened(byte kind, byte[] payload) }`.

- [ ] **Step 1: Failing tests:** `goldenVectors` (key, salts, three frames each way → exact ciphertext from the golden file); `tamperedFrameFails`; `replayedFrameFails` (same frame twice → second fails); `directionsDiffer`.
- [ ] **Step 2–4:** FAIL → implement per Global Constraints → pass. Generate the golden file once from this implementation and freeze it. Commit `core: relay end-to-end crypto with golden vectors`.

### Task 9: `RELAY` kind, preferences, default

**Files:** Modify `transport/TransportKind.java`, `PilotPreferences.java`, `PairingStore.java`, `transport/PilotTransport.java`, `Pilot.java:112`; Test `TransportsTest.java`, `PilotPreferencesTest` (create if absent)

**Interfaces:**
- `TransportKind.RELAY("relay", "BotMaker relay", true)`, first in `offered()`.
- `PilotPreferences.transport()`: unset or unknown → `RELAY` (was `TAILNET`); a saved id is kept.
- `PairingStore` gains `relayId()`/`relayId(String)`, `relaySecret()`/`relaySecret(String)`, `relayKey()`/`relayKey(String)`; token reset clears `relayKey` only.
- `PilotTransport` gains `default String pairingLink(String baseUrl, String token) { return baseUrl + "/?token=" + token; }`; `Pilot.state()` calls it instead of the concatenation at line 112.
- `PilotTransport.of(RELAY | UNKNOWN, …)` → `new RelayTransport(...)` (Task 10).

- [ ] **Step 1: Failing tests:** `freshInstallDefaultsToRelay`, `savedTailnetIsKept`, `offeredListsRelayFirst`, `tokenResetClearsRelayKeyNotId`, `directTransportLinkUnchanged` (`http://h:1/?token=x`).
- [ ] **Step 2–4:** FAIL → implement → pass; commit `core: RELAY transport kind, the default`.

### Task 10: `RelayTransport`

**Files:** Create `transport/RelayTransport.java`, `transport/relay/{RelayClient,PhoneBridge}.java`; Test `RelayTransportTest.java` (runs the relay's `RelayServer` with `MemoryStore` as a test dependency, `botmaker-relay` `test-jar`, scope test)

**Interfaces:**
- Consumes: `RelayCrypto`, `PairingStore` relay fields, relay messages (Task 3's JSON shapes; core keeps its own small parser, no runtime dependency on the relay).
- `RelayTransport(URI relayBase, PairingStore store)`: `bindHost()` `127.0.0.1`; `available()` no when the relay's `/health` fails (`reason` "The BotMaker relay cannot be reached.", `fix` "Check this PC's internet, or pick another way to connect."); `open(port)` registers if `relayId` is empty, keeps the control socket (ping 30 s, backoff 1 s→60 s), returns `relayBase + "/p/" + relayId`; `pairingLink` → `base + "#t=" + token + "&k=" + relayKey` (mints `relayKey` if empty); `lost()` completes on `replaced` or after 10 failed reconnects.
- `PhoneBridge`: on `incoming`, opens the data socket, exchanges `hello` salts, decrypts the first frame for the token, opens `ws://127.0.0.1:<port>/ws?token=<token>`; on local open sends `paired`; on decrypt failure or local 1008 (`BAD_TOKEN_REASON`) sends `refused` and closes the phone with reason `pairing changed`.

- [ ] **Step 1: Failing tests:** `phoneTalksToPilotServerThroughRelay` (real `PilotServer` + relay + a test phone using `RelayCrypto.phoneSide` → receives the server's first `runs` message); `wrongKeyIsRefused`; `wrongTokenIsRefused`; `replacedStopsReconnecting`; `relayDownIsUnavailable`; `linkHasSecretsOnlyInFragment`.
- [ ] **Step 2–4:** FAIL → implement → pass; commit `core: RelayTransport bridges relay phones to the local Pilot server`.

### Task 11: Wake and relay video limits

**Files:** Modify `Pilot.java` or `PilotServer.java` (where `CoreEvent.InputAsked` reaches `PilotStatuses`), `PilotVideo.java`, `PilotServer.java` (JPEG period); Test `PilotWakeTest.java`, `PilotVideoTest`

**Interfaces:** `PilotTransport` gains `default void wake() {}`; `RelayTransport.wake()` sends `{"type":"wake","v":1}` at most once a minute. `PilotServer` calls `transport.wake()` when an ask it would show (`PilotStatuses`) appears and no connected client is watching (none, or all paused).

- [ ] **Step 1: Failing tests:** `askWithNoPhoneWakes`; `askWhilePhoneWatchingDoesNotWake`; `secondAskWithinAMinuteDoesNotWake`; `relayVideoTargetsThreeMbit` (the encoder's bitrate for `RELAY` ≤ 3 000 000); `relayJpegAtThreeFps`.
- [ ] **Step 2–4:** FAIL → implement → pass; commit `core: wake phones through the relay on a question; relay video limits`.

## Part 3 — phone app (`botmaker-pilot`)

### Task 12: Relay links and endpoints

**Files:** Modify `web/src/types.ts` (`Endpoint`), `web/src/config.ts` (`parseUrl`, `initialEndpoint`, `wsUrl`, `connectionLabel`); Test `web/src/config.test.ts`

**Interfaces:** `Endpoint` gains `relay?: { pcId: string; key: string }`; `wsUrl` for a relay endpoint → `wss://<host>/relay/phone/<pcId>` (no token in it); `connectionLabel` → `<host> (relay)`.

- [ ] **Step 1: Failing tests:** `parseUrl("https://pilot.botmakerhub.com/p/abc#t=tok&k=key")` → `{host:"pilot.botmakerhub.com", port:443, token:"tok", secure:true, relay:{pcId:"abc", key:"key"}}`; served at `/p/abc` with that fragment, `initialEndpoint()` returns it and then clears the fragment from the address bar (`history.replaceState`); old `?token=` links parse as before; `wsUrl` of a relay endpoint has no `token=`.
- [ ] **Step 2–4:** `cd botmaker-pilot/web && npx vitest run src/config.test.ts` FAIL → implement → pass; commit `pilot: relay pairing links`.

### Task 13: Relay socket

**Files:** Create `web/src/relayCrypto.ts`, `web/src/relaySocket.ts`, `web/src/relay-crypto-golden.json` (copy of Task 8's), `web/src/relay-golden.json` (copy of Task 3's); Modify `web/src/usePilot.ts:230`; Test `relayCrypto.test.ts`, `relaySocket.test.ts`

**Interfaces:** `class RelaySocket` with the subset of `WebSocket` that `usePilot` uses (`binaryType`, `send`, `close`, `onopen`, `onmessage`, `onclose`, `onerror`, `readyState`); it opens when the relay says `paired`; it sends the token as its first sealed frame; relay text messages are handled inside (`offline` → close with reason `This PC is offline.`, `busy` → `The relay is busy; try again later.`, close reason `pairing changed` → `The pairing changed: scan the code again.`). `usePilot` makes `new RelaySocket(endpoint)` when `endpoint.relay` is set.

- [ ] **Step 1: Failing tests:** `goldenVectorsMatchJava` (same frames as Task 8); `sealedTextArrivesAsString`, `sealedBinaryArrivesAsArrayBuffer`; `offlineShowsMessage`; `refusedShowsPairingChanged`; `relayMessagesGoldenParses`.
- [ ] **Step 2–4:** FAIL → implement with Web Crypto (`HKDF`, `AES-GCM`) → pass; commit `pilot: end-to-end encrypted relay socket`.

### Task 14: FCM registration (Android)

**Files:** Modify `package.json` (`@capacitor/push-notifications` ^6), `android/app/build.gradle` (google-services plugin), add `android/app/google-services.json` (the BotMakerDev Firebase project; not secret); Create `web/src/push.ts`; Test `push.test.ts`

**Interfaces:** `registerPush(socket: RelaySocket): Promise<void>`: native only (`Capacitor.isNativePlatform()`), asks permission once, gets the token, sends `{"type":"register-push","v":1,"token":…}` after `paired`; a tap on the notification opens the app on its last connection.

- [ ] **Step 1 (user):** create the Firebase project `botmaker-pilot` (Cloud Messaging only), download `google-services.json`, and a service-account key for the relay (kept off the laptop's repos; typed on the Pi in Task 16).
- [ ] **Step 2: Failing tests:** `noPushInBrowser`; `registersAfterPaired`; `permissionDeniedIsQuiet` (no error shown, no retry until the next launch).
- [ ] **Step 3–4:** implement → pass; build the APK (`npx cap sync android`, Gradle assemble) and install on a phone; commit `pilot: FCM wake registration`.

## Part 4 — hosting (homelab repo, `~/IdeaProjects/homelab`)

### Task 15: Postgres on the Pi

**Files:** Create `stacks/postgres/{compose.yml,README.md}`, `ansible/roles/postgres/{tasks/main.yml,defaults/main.yml}`; Modify `ansible/site.yml`, `ansible/roles/backup` (a `pg_dump -Fc` before restic)

- [ ] `postgres:17` pinned by digest, port `127.0.0.1:5432` only, data under `/srv/stacks/postgres/data`, password from `/srv/stacks/postgres/.env` (user types it; the role waits for it like `tunnel`); role creates database `botmaker`, user `pilot_relay` owning schema `pilot` only.
- [ ] Verify: `psql` as `pilot_relay` cannot create outside `pilot`; a backup run holds the dump; restore into a scratch container lists the tables. Commit.

### Task 16: The relay on the Pi

**Files:** Create `stacks/pilot-relay/{compose.yml,README.md}`, `ansible/roles/pilot_relay/…`; Modify `stacks/caddy/Caddyfile` (public listener: `@pilot host pilot.botmakerhub.com` → `reverse_proxy 127.0.0.1:8095` above the 404 fallback), `stacks/monitoring/README.md` (Kuma check `https://pilot.botmakerhub.com/health`)

- [ ] **User:** Cloudflare tunnel route `pilot.botmakerhub.com` → `http://127.0.0.1:8088`; FCM key into `/srv/stacks/pilot-relay/fcm.json` (mode 600) by `nano` on the Pi.
- [ ] Verify: `curl https://pilot.botmakerhub.com/health` → `{"ok":true,"v":1}` 20/20; `https://pilot.botmakerhub.com/p/x` serves the web app; `*.home` names still 403 through it; CrowdSec sees relay requests in `public.log`. Commit.

### Task 17: End to end

- [ ] On the laptop, a core on the default transport shows a `https://pilot.botmakerhub.com/p/…#t=…&k=…` QR.
- [ ] A phone on mobile data with no Tailscale scans it: live view, Stop, an answered question.
- [ ] App closed, a run asks: the phone gets the notification within 30 s; tapping it opens the question.
- [ ] Token reset on the PC: the phone shows `The pairing changed: scan the code again.`
- [ ] `docker logs` of the relay hold no token, key or frame content. Record results in the spec's folder notes and both repos; commit.
