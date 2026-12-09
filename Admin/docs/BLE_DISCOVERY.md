# BLE discovery (daemon v8.32.0)

Proximity discovery over Bluetooth Low Energy: which Omni nodes are physically
near this one. Engine: `Admin/omni_ble_discovery_engine.py`.

## Wire format: a resolvable private token (v8.35.0)

**No stable identifier is broadcast over Bluetooth, in any mode.** Until v8.35.0
the `0xFFA0` service data was the first 16 bytes of the node key, which let any
scanner track the phone. That frame is gone and is refused if heard.

The Omni Node app (`NodeRadio.kt`) now advertises service UUID **0xFFA0** with
20 bytes of service data, built by the daemon (`GET :5000/api/ble/advert`):

```
version 0x02 (1) | nonce (4, random) | 3 x tag (5 each)
tag = HMAC-SHA256(K, 0x02 | period u64 BE | nonce | advertiser pubkey)[:5]
K   = HKDF-SHA256(ikm = the pairing's mesh key, salt = "", info = "OMNI_BLE_RPA_V1")
period = floor(unix time / 900)
```

- One tag slot per **paired** peer key (quiet-mesh pairings hold a shared mesh
  key), up to 3; with more pairings a different window of 3 is covered each
  period, so every peer gets a slot at least every ceil(n/3) periods. Unused
  slots are random and slots are shuffled, so the frame is always 20 bytes of
  noise to a stranger and does not reveal how many pairings exist.
- **Rotation:** a new nonce/tag set every ~15 minutes, switched 0–90 s after
  the period boundary (random jitter), and at once when pairings change. The
  phone restarts the advertisement whenever the frame changes, so the
  Bluetooth random address rotates in step with the token.
- **Resolving:** a node tries each paired key over the current and previous
  period (`RPA_GRACE_PERIODS = 1`). A stranger's frame, a replay from an
  older period, or a legacy key-prefix frame resolves to nothing. Binding the
  advertiser key into the tag means a node never mistakes its own advert for
  its peer's.
- **No pairing → no advert:** with no shared key nobody could resolve a token,
  so `/api/ble/advert` answers `enabled: false` and the phone does not
  advertise `0xFFA0` at all (it still scans).
- **Legacy budget:** flags 3 + 16-bit UUID list 4 + service data 2+2+20 = 31
  bytes. No device name, no TX power.
- **Old peers fail closed:** the version byte (0x02) is checked; the old
  16-byte frame has none and is dropped. An old phone that hears a new frame
  sees random bytes it cannot match to anyone.

## Flow

`GET :5000/api/ble/advert` (loopback) →
`{enabled, reason, service_uuid, service_data_hex, frame_version, rotate_s, expires_in_s}`.

Phone radios are unreachable from Python on Android, so the radio layer reports
what it hears:

`POST :5000/api/ble/nearby` (local token)
```json
{"seen": ["<40 hex service data>", "..."]}
```
At most 64 values per report. Each is resolved against the paired keys. A match
records that paired peer (key prefix, in memory only; 90 s freshness, bounded
at 256) and is echoed back in `resolved`, so the phone knows which device to
open a GATT introduction with (it is never told who the peer is). Everything
else is counted in `unresolved` and dropped; nothing about a stranger is kept.

Read it back in **node-health** (`:9100` `GET /api/v1/telemetry/node-health`):

```json
"ble": {"nearby": 1, "prefixes": ["aaaa..."], "last_seen_ago_s": 3.2,
        "reports": 5, "rejected": 1}
```

`prefixes` are only ever *paired* peers this node resolved (local view, never
on air). Node-health lists `ble_discovery` and `ble_rpa` in `features`.

## Trust and privacy

- A sighting is a **hint, never a peer**: peers are still made only by signed
  beacons, quiet-mesh pairing, addressed radio peers (RADIO_PEERS.md), or WAN
  dial-out.
- Nothing about proximity is written to disk, per the no-logs posture; tokens
  and keys are never logged.
- **Introductions follow resolution:** the phone opens a GATT introduction only
  with a device whose token resolved to a paired peer, and (v8.36.0) the GATT
  server hands nothing identifying to anyone before a mutual pairing proof —
  see the handshake below.

## The introduction handshake (v8.36.0, feature `ble_intro_v3`)

Until v8.35.0 the GATT characteristic (0xFFA1 / 0xFFA2) served the signed
introduction — full node key — to any device that connected. Now the radio
layer only carries bytes; every step runs in the daemon through loopback
`POST :5000/api/ble/intro` (local token), and no key or stable id moves
before both sides have proved the pairing:

| msg | direction | content |
|---|---|---|
| M1 | client → server (write) | `V 01` + 16-byte client nonce |
| M2 | server → client (read) | `V 02` + 16-byte server nonce |
| M3 | client → server (write) | `V 03` + HMAC(Ki, "client" ‖ V ‖ nc ‖ ns) |
| M4 | server → client (read) | `V 04` + HMAC(Ki, "server" ‖ V ‖ nc ‖ ns) + AES-GCM(server introduction) |
| M5 | client → server (write) | `V 05` + AES-GCM(client introduction) |

- `Ki = HKDF-SHA256(pairing mesh key, info "OMNI_BLE_INTRO_V1")`; session key
  `HKDF(Ki, salt nc ‖ ns, info "OMNI_BLE_INTRO_V1/session")`, AES-GCM with a
  direction byte as nonce (`cryptography`, already pinned).
- The client proves first (it knows which pairing from the resolved 0xFFA0
  token); the server tries each pairing's Ki, so a stranger gets only a random
  nonce, its session is dropped and the radio layer disconnects it.
- The introduction inside is the same signed `omni.p2p.hello.v1` record as
  before and goes through the `/api/ble/met` checks; it must be the identity
  of the pairing the proof named.
- Nonces are single-use (a replayed M1, or a recorded M3 in a new session, is
  refused), sessions expire after 30 s (max 8), and new server sessions are
  rate-limited (burst 6, then one per 10 s). The radio layer also limits
  attempts per connecting device, in memory only.
- `V` is `INTRO_VERSION` (0x03). Any other version — including a Node 0.6.6
  shell that still expects a plain readable blob — fails closed, and
  `GET /api/ble/introduction` is gone (404), so an old shell has nothing to
  serve.

Body shapes: client start `{"role":"client","token":"<resolved frame>",
"endpoints":[...]}`, client step `{"role":"client","sid","msg"}`, server step
`{"role":"server","sid"?,"msg","endpoints"?}`; answer `{sid, msg, done, close,
met}`. Nothing in the handshake is logged.

## Wi-Fi Aware publish (v8.36.0, feature `aware_rpa`)

The Aware publish used to carry `{"h": node key}`. Its service-specific info
now carries the same kind of rotating resolvable frame, keyed by a separate
label (`HKDF(mesh key, "OMNI_AWARE_RPA_V1")`) so it can't be linked to the
BLE token: `GET :5000/api/radio/aware-token` (off with no pairing — then the
phone doesn't publish), `POST /api/radio/aware-resolve {"seen": [...]}` (which
tokens are paired peers, nothing more), and `POST /api/sync/peers` takes
`{"rpa": token}` for `wifi_aware` and resolves it in the daemon (403 for a
stranger).

## Wi-Fi Aware data-path passphrase (v8.36.1, feature `aware_psk`)

Up to v8.36.0 every Node built its Aware data path with one app-wide
passphrase, so anyone with the APK could join a Node's data path. Everything
on `:5005` was already authenticated above the link (events are signed, quiet
sessions and pairing are signed handshakes, the mesh header is only a name), so
nothing could be forged — but a stranger could reach `:5005` over the Aware
link and the link gave no confidentiality. Now:

- `Kp = HKDF(pairing mesh key, "OMNI_AWARE_PSK_V1")`,
  passphrase = base64url(`HKDF(Kp, salt = min(tA,tB)||max(tA,tB), "OMNI_AWARE_PSK_V1/session")`)
  (43 chars). `tA`/`tB` are both peers' rotating Aware tokens (fresh nonce
  each rotation), so both sides derive the same value, it changes every
  rotation and per pairing, and nobody without the mesh key can derive it.
- `POST :5000/api/radio/aware-psk {"peer": peer token, "own": our token as the
  peer saw it}` — loopback only and **always** needs the local token (even when
  `OMNI_LOCAL_TOKEN` is off). The peer token must resolve to a pairing and
  `own` must resolve to this node under that same pairing; otherwise 404 and no
  passphrase. The passphrase is never logged or stored.
- Omni Node (0.6.8+) only builds a data path to a peer whose token resolved,
  with this passphrase. There is no shared fallback; the hard-coded one is gone.
- Tests: `tests/test_aware_psk.py`.

## Introductions: the BLE-met record (v8.33.0)

A completed GATT handshake is more than a sighting. The peer hands over an
**introduction** (sealed, since v8.36.0): its full public key, mesh, display name, current endpoints,
and a signature over the `omni.p2p.hello.v1` bytes (`hello_bytes(node_id,
mesh_id, ts)` — no new crypto format). The radio layer hands it to
`POST :5000/api/ble/met` (loopback + local token). The daemon verifies the
signature, the mesh and the allowlist (same checks as `/p2p/hello`), and only
then:

- stores the meeting in `~/.omni/ble_met.json` — persistent across restarts,
  **not** on the 120 s radio-peer TTL (a meeting is a durable fact, like a
  pairing; this is the one BLE artifact written to disk, and it holds only
  what the peer signed an introduction for: public key, name, endpoints);
- registers every dialable endpoint at once via the radio-peer path
  (transport `ble`), so catch-up syncs on the next wake; and re-registers
  them at startup;
- keeps the stored endpoints in the catch-up dial set for 24 h after the
  meeting, so when an IP path appears later the two nodes sync without
  re-doing the introduction.

The signature covers the identity (node_id / mesh / ts, 5-minute window),
not the endpoints: endpoints stay dial hints, and the sync they trigger is
itself signature-gated end to end. Node-health's `ble` block gains a `met`
summary (count + key prefixes); the telemetry `ble_discovery` counts gain
`met` / `met_accepted`.

## Tests

`tests/test_ble_discovery.py` — token frame: no node-key bytes in any advert,
31-byte budget, rotation across periods (and jitter), a paired peer resolves,
a stranger / own advert / legacy key-prefix frame don't, replays from an older
period fail after the grace window; registry expiry and bounds; plus a
live-daemon pass with a seeded pairing: `/api/ble/advert` → resolve →
`/api/ble/nearby` → node-health, `active_peers` staying 0.

`tests/test_ble_intro.py` — the handshake: no key bytes in any pre-auth
message or Aware token, a stranger (either role) gets nothing and is closed, a
paired peer completes the exchange (also against the live daemon), replayed
nonces / proofs are refused, other versions fail closed, rate limit + expiry,
`/api/ble/introduction` is gone, Aware token resolve + `/api/sync/peers`
`rpa`.

`tests/test_ble_met.py` — the met store (persistence, dial window, bounds)
plus a live-daemon pass: a verified introduction registers a peer and
persists; a bad signature, a wrong mesh and a stale hello do not.

## Not here

- The desktop daemon has no BLE stack and no server path; its registry simply
  stays empty. BLE is a phone/edge transport. (The met endpoint exists there
  too, but nothing reports to it without a radio layer.)
- NodeRadio reports sightings to `/api/ble/nearby` since Omni-Node-Daemon
  PR #14; the GATT handshake (writes + reads on 0xFFA2 relayed to
  `/api/ble/intro`) since Node 0.6.7.
