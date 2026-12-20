# Pilot relay — design

2026-12-20. A new Pilot transport, `RELAY`, through a relay the project runs at `pilot.botmakerhub.com` (today on
the user's homelab Pi, behind its Cloudflare Tunnel; a VPS if it grows). Follows the pilot-in-core design
(`2026-11-26-pilot-in-core-design.md`) and the ask-once choices design (`2026-12-12-ask-once-choices-design.md`).

## Why

The user, 2026-12-20: what the relay removes is "the need of relying on tailscale to receive botpilot data, be it
when asking user input or just seeing live run", for every BotMaker user, not only the user.

Today's transports (`botmaker-core/.../pilot/transport/`) each fall short of that:

| Transport | Why it is not enough |
|---|---|
| Tailnet, Funnel | Tailscale on the PC (and on the phone for the tailnet) |
| LAN | Home only |
| Quick tunnel | `cloudflared` installed on the PC; a new address at every start, so the phone pairs again; no uptime promise |

And none of them can reach a phone whose app is closed, which is when a run's question matters most.

## The user's calls (2026-12-20)

| Question | Call |
|---|---|
| Should a closed app be woken when a run asks a question | **Yes**: a push notification |
| Push channel | **FCM**, accepted ("i'm okay with it"), with no content in the push |
| Database | **Postgres, directly** ("why not postgres directly ?"), not SQLite, not Firebase or Supabase |
| iPhone | **Out of scope** ("forget ios for now") |
| Approach | **A, an end-to-end encrypted pipe** ("A definitely") |
| Growth | "i'll switch to vps if it ever grows that much": the relay must run the same on a VPS |
| Default transport | **The relay** ("relay is the default"), in place of the tailnet; design approved the same day |

## Approaches weighed

| | |
|---|---|
| **A. An encrypted pipe** | The relay pairs a PC's socket with a phone's and copies frames it cannot read; push by FCM. Nothing to install on the PC; nothing readable on the relay. Video crosses the relay's connection twice. **Chosen.** |
| B. A relay that speaks Pilot | Keeps questions while the PC is off, fans one video out to several phones. Must read everything, so no end-to-end encryption; duplicates core. Rejected. |
| C. A Cloudflare tunnel per user, handed out by the relay | No video through the relay, but `cloudflared` on every PC, a tunnel-creating Cloudflare key on the relay, and anyone with BotMaker can serve any page under `botmakerhub.com`. Kept as the fallback if A's bandwidth runs out. |

## Goals, non-goals, anti-goals

- Goals: Pilot (live view, run control, questions) from anywhere with no Tailscale and nothing installed on the
  PC; a pairing that survives restarts; the closed app woken when a run asks; the relay sees no content.
- Non-goals: iPhone (no web push, no iOS app, for now); questions kept while the PC is off (a question exists only
  while its run does); several relays or regions; BotMaker accounts (the relay knows PCs and phones, not people);
  JPEG at full rate through the relay.
- Anti-goals: the relay or Cloudflare able to read a frame, a question, an answer or the pairing token; anything on
  the relay that lets a stranger reach a PC without its pairing; the relay serving content a user chose (a page
  under the project's domain); Pilot depending on the relay alone (the other transports stay, one setting away, and
  work when the relay is down); one heavy user taking the relay's whole bandwidth.

## Design

### Parts

| Part | Where | What changes |
|---|---|---|
| The relay | a new program, in a new submodule (name left to the builder, e.g. `botmaker-relay`) | new |
| `RelayTransport` | `botmaker-core/.../pilot/transport/` | new, beside `QuickTunnelTransport`; `TransportKind.RELAY` |
| The phone app | `botmaker-pilot/web` (+ `android` for FCM) | a relay socket that encrypts, relay links, FCM registration |
| Hosting | the homelab repo (`stacks/pilot-relay`, `stacks/postgres`, Ansible roles) | new; not this repo's |

`PilotServer` and the Pilot wire do not change: the relay carries the same WebSocket messages, encrypted.

### How a phone reaches a PC

1. **The PC registers once.** `RelayTransport` asks the relay for an identity: `pcId` (128 random bits, base32)
   and `pcSecret` (256 bits). The relay stores `pcId` and a hash of `pcSecret`. The PC keeps both, with the pairing
   token, in its `PairingStore`. Token reset also resets the relay key (below), not the `pcId`.
2. **The PC stays connected.** `open(port)` dials one control socket, `wss://pilot.botmakerhub.com/relay/pc`,
   authenticated by `pcSecret`, and keeps it up (pings under Cloudflare's 100 s idle cut; reconnect with backoff;
   `lost()` completes when it gives up). `open` returns the base address `https://pilot.botmakerhub.com/p/<pcId>`.
3. **The pairing link.** For this transport the link the QR carries puts the secrets in the fragment, which a
   browser never sends to a server: `https://pilot.botmakerhub.com/p/<pcId>#t=<token>&k=<key>`. `k` is 256 random
   bits kept by the PC (the **relay key**). `Pilot.java` builds `baseUrl + "/?token="` today; the transport gets a
   say in the link's shape.
4. **A phone connects.** It dials `wss://pilot.botmakerhub.com/relay/phone/<pcId>`. The relay tells the PC over the
   control socket (`incoming <connId>`); the PC opens a data socket for it (`/relay/pc/<connId>`, authenticated by
   `pcSecret`), and the relay copies frames between the two sockets, unread. No PC connected: the phone gets
   "This PC is offline." and the relay closes.
5. **The PC side is a bridge.** For each data socket, `RelayTransport` decrypts, and opens an ordinary local client
   socket to its own server, `ws://127.0.0.1:<port>/ws?token=<token from the phone's first message>`, and copies
   both ways. So `PilotServer` checks the token exactly as for every other transport, and knows nothing of the
   relay.
6. **The PC confirms.** Once the local server accepted the token, the PC tells the relay `paired <connId>`. Only a
   confirmed phone socket may register for push (below). A socket that does not decrypt, or whose token is refused,
   is closed by the PC, and the PC tells the relay, which counts it against that `pcId` and the phone's IP.

### End-to-end encryption

Every frame on a data socket is encrypted with keys derived from the relay key, so Cloudflare (which ends TLS) and
the relay see only ciphertext and sizes.

- Two keys, one per direction, from HKDF-SHA256 over the relay key with a per-connection salt both sides send in
  the clear on their first frame. AES-256-GCM per frame, the nonce a per-direction counter. A replayed, reordered or
  altered frame fails to decrypt and ends the connection. Web Crypto and the JDK both have every piece.
- The phone's first encrypted message carries the pairing token; the PC's bridge uses it on the local socket.
- What the relay still sees: `pcId`s, IPs, when sockets open and close, and how many bytes pass. That is said in the
  app's privacy line.

The builder may pick an equivalent construction (a Noise pattern, say), as long as the relay key never leaves the
PC and the phone, and a tampered frame is refused.

### Waking the phone

- **Registration.** The Android app (Capacitor, `@capacitor/push-notifications`) gets an FCM token, and sends it to
  the relay over its **confirmed** phone socket, as a relay message outside the encrypted frames
  (`register-push <fcmToken>`). The relay stores it against the `pcId`. A browser has no push here (no web push in
  scope).
- **The push.** When a run asks a question, core sends `wake` on the control socket, with nothing else. The relay
  sends every phone registered for that `pcId` an FCM notification whose text is fixed and the same for everyone
  ("BotMaker Pilot — A run is waiting for you."). Tapping it opens the app, which connects and reads the question
  over the encrypted socket. Google learns only that this phone was woken, when.
- Core sends `wake` only for a question the phone can answer (the ask-once rules: never a `Secret`), at most once a
  minute per PC, and not while a phone is connected and watching.
- An FCM token FCM reports as gone is deleted. A phone that unpairs (or a token reset on the PC) deletes its
  registrations: the phone by `unregister-push` for that PC, the PC by `forget-push` for all of its phones (see
  [Relay messages](#relay-messages-wire-format)).
- The Firebase project is the project's (BotMakerDev), used for Cloud Messaging only. `google-services.json` ships
  in the APK (not a secret); the relay's FCM service-account key is a secret on the relay host, typed there by the
  user, never in a repo or chat.

### Bandwidth

Pilot streams 1280 px at 24 fps (`Preview.MAX_EDGE`, `PilotServer.FRAME_FPS`). Estimated per watched run:
H.264 1.5–3 Mbit/s, JPEG 15–25 Mbit/s. Through the relay each byte crosses its connection twice (in from the PC,
out to the phone).

- **H.264 is the relay's format.** Over the relay, JPEG drops to a few frames a second (the builder picks, about 2–4).
- **A cap per watched run**, about 3 Mbit/s. Core's encoder targets it on this transport. The relay enforces it by
  backpressure (it stops reading a PC's socket that exceeds it), and core's `SendQueue` already drops frames under
  backpressure.
- **A cap on the total**, set by the host (start at 150 Mbit/s on the Pi). Past it, the relay refuses new phone
  sockets with "The relay is busy; try again later.", and says so on the PC. Small control traffic of already-open
  sockets keeps flowing.
- A phone with the app in the background gets no frames (the existing pause rules), only the push.
- Rough size: 5–10 people watching at once is 20–30 Mbit/s, easy on the Pi; 100 at once is about 200 Mbit/s each
  way, which is the cue to move the relay to a VPS.

### Abuse

- `pcId` is unguessable, and a phone socket reaches nothing but a PC that will refuse it without the relay key and
  the token.
- Per IP: a limit on new phone sockets a minute and on refused ones (then a pause). Per `pcId`: at most 4 phones at
  once. Registration of new PCs is rate-limited per IP.
- On the Pi, the relay sits behind Caddy's public listener, so CrowdSec and the 300 req/min limit apply to every
  socket opened.
- The relay serves no page a user controls. It serves the Pilot web app (the `botmaker-pilot/web` build of its own
  release) at `/p/<pcId>`, so a phone with no APK works in a browser.

### Data (Postgres)

One schema, `pilot`, and a database user that sees only it.

| Table | Columns | Kept until |
|---|---|---|
| `pcs` | `pc_id`, `secret_hash`, `created`, `last_seen` | 90 days unseen |
| `push_targets` | `pc_id`, `fcm_token`, `created`, `last_seen` | the phone unpairs, FCM says gone, or its PC is deleted |

Nothing else is stored: no frames, no questions, no IPs beyond the logs' retention.

### The relay program

Java 25 and Jetty 12, like core (my call: one stack the project already knows; Jetty's WebSockets are what core
moved to). Listens on plain HTTP on loopback (Cloudflare or a VPS's reverse proxy ends TLS); configured by
environment (database URL, FCM key file path, caps); a health route for monitoring; logs as JSON lines. Ships as an
arm64 and amd64 container image, so the Pi and any VPS run the same thing.

### Relay messages (wire format)

Added 2026-12-20 by the final-review fix wave; the source of truth for the exact text is botmaker-relay's
`relay-messages-golden.json` (copied byte for byte into botmaker-pilot as `relay-golden.json`, SHA-256 pinned).

Every relay message is one WebSocket **text** frame holding a JSON object `{"type":"<type>","v":1, …fields}`, in
that key order. A reader ignores a message whose `type` or `v` it does not know, a field it does not know, and a
required field that is missing, empty or not a string. Binary frames on a data socket are ciphertext and are never
read by the relay.

| Type | Direction | Fields | Meaning |
|---|---|---|---|
| `incoming` | relay → PC (control) | `connId` | a phone waits; open `/relay/pc/<connId>` |
| `replaced` | relay → PC (control) | | another control socket of this `pcId` took over |
| `paired` | PC → relay (control) | `connId` | the local server took this phone's token |
| `paired` | relay → phone | (none) | the PC confirmed this phone; push messages are accepted from now on |
| `refused` | PC → relay (control) | `connId` | close the phone with 1008 `"The PC refused"`, count a strike |
| `wake` | PC → relay (control) | | push every phone registered for this PC (once a minute at most) |
| `forget-push` | PC → relay (control) | | delete every push registration of this PC (token reset) |
| `offline` | relay → phone | | no PC connected; the relay closes |
| `busy` | relay → phone | | the relay is at a cap; the relay closes |
| `register-push` | phone → relay | `token` (≤ 4096 chars) | wake this phone for this PC; paired phone sockets only |
| `unregister-push` | phone → relay | `token` (≤ 4096 chars) | stop waking this phone for this PC only; paired phone sockets only |
| `push-ack` | relay → sender | `of`: `register-push`, `unregister-push` or `forget-push` | that change is stored |
| `push-nack` | relay → sender | `of`, as above | that change was not made (relay busy, database failed, or a register over the PC's cap of 10); the sender retries |
| `hello` | each end of a data pipe, forwarded | `salt` (16 bytes, base64url, no padding) | key salt; one per end |

`unregister-push`, `push-ack` and `push-nack` are new in the fix wave. An older relay ignores `unregister-push`
(unknown type) and never acks it, so a new app against an old relay keeps the unregistration as a debt; older apps and
older PCs ignore `push-ack` and `push-nack` (unknown types are dropped on both). The phone sends `unregister-push`
when the person forgets a relay PC in the app: on a short socket opened for that purpose (hello, token frame,
`paired`, `unregister-push`, then it waits for `push-ack`, then closes). Without the ack, the app keeps a debt and
tries again on later launches until it succeeds, the PC refuses the pairing (a token reset already forgot every
registration), or the same PC is saved again. A debt holds only what that socket needs (relay address, pcId, key,
pairing token), and is dropped after 7 days or 10 failed attempts, whichever comes first. The PC, on a `push-nack`
of its `forget-push`, keeps the forget owed and sends it again 30 s later or on its next connection.

Limits every relay socket enforces (also new in the fix wave):

- A text frame over 8 KiB closes the socket with 1009. Binary frames keep the 4 MiB cap.
- More than a burst of 20 texts, refilled at 10 a second, closes the socket with 1008 `"Too many messages"`.
- A phone whose data socket the PC opened must be confirmed (`paired`) within 20 s. Past that the relay closes it with
  1008 `"Not paired in time"` and counts a strike against (`pcId`, the phone's address), like a refusal. The PC's
  bridge gives up sooner on its own: no token frame, or no answer of the local server, within 15 s, and it sends
  `refused`.
- Push changes are one idempotent SQL statement each: `forget-push` deletes the PC's rows, `unregister-push`
  deletes the (PC, token) row only (a phone never removes another token or another PC's rows), `register-push`
  inserts unless the PC already holds 10 other tokens, checked in the same statement. They run off the socket
  threads on 4 store threads (a PC always on the same one, so one socket's changes apply in the order sent), each
  with a queue of 64, on at most 4 database connections. A PC may have at most 4 changes queued or running; past
  that only that PC is refused, so it cannot fill a queue shared with other PCs. Every change is answered on the
  socket that sent it: `push-ack`, or `push-nack` when a queue is full, the database fails or times out, or the
  cap refuses. Nothing is dropped silently and nothing is widened; the texts that ask are limited by the rate above.
- A socket that leaves 16 of these answers unsent (it does not read) is closed with 1013 `"Too many unread
  answers"`; it reconnects. The relay never blocks or queues on it.
- `seen` runs on its own thread, not the push threads: on a PC's connect, and once an hour for every connected PC
  in one `UPDATE`. A `seen` that finds its queue (64) full is skipped and logged; the next hour marks the PC again.

### Hosting on the Pi (the homelab repo, not this one)

Recorded in the homelab's `docs/notes/phase-8.md`: Cloudflare route `pilot.botmakerhub.com` to
`http://127.0.0.1:8088`; an `@pilot host` block in Caddy's public listener to the relay; `stacks/postgres` (private,
`127.0.0.1`, nightly `pg_dump` into the restic backup) and `stacks/pilot-relay`, each an Ansible role; an Uptime
Kuma check on the health route.

## Compatibility

- An APK that knows no relay links opens the relay's web app in a browser; it is offered the update on launch.
- `TransportKind` gains `RELAY`, and **the default becomes `RELAY`**: `PilotTransport.of(UNKNOWN, …)` and a fresh
  install open the relay. A user who saved a transport keeps it. A preference naming `RELAY` on an older core reads
  as `UNKNOWN`, which there is the tailnet.
- When the relay is unreachable or busy, the PC's Pilot window says so and offers the other transports; it does not
  switch by itself (a silent switch would change the pairing link under the phone).
- The relay's own messages (`incoming`, `paired`, `wake`, `register-push`, `unregister-push` and the rest of
  [Relay messages](#relay-messages-wire-format)) are versioned from the first release; a
  client ignores what it does not know, as the Pilot wire does.

## Left to the builder

- The submodule's name, its release steps and its place in `sluice.yml`; the image's registry.
- The exact encryption construction and frame format, within the rules above.
- JPEG's frame rate over the relay; the encoder setting core uses to stay under the per-run cap.
- How the transport shapes the pairing link (a method on `PilotTransport`, or the `Opened` record).
- The wording of the relay's errors on the phone and the PC.
- Whether core's `wake` is triggered from the ask-once question store or from the run.
