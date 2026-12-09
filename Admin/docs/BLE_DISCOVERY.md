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
  with a device whose token resolved to a paired peer. Known gap: the GATT
  server still serves the signed introduction (full key) to any device that
  connects; encrypting it to the pairing key is a follow-up.

## Introductions: the BLE-met record (v8.33.0)

A completed GATT exchange is more than a sighting. The peer hands over an
**introduction**: its full public key, mesh, display name, current endpoints,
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

`tests/test_ble_met.py` — the met store (persistence, dial window, bounds)
plus a live-daemon pass: a verified introduction registers a peer and
persists; a bad signature, a wrong mesh and a stale hello do not.

## Not here

- The desktop daemon has no BLE stack and no server path; its registry simply
  stays empty. BLE is a phone/edge transport. (The met endpoint exists there
  too, but nothing reports to it without a radio layer.)
- NodeRadio reports sightings to `/api/ble/nearby` since Omni-Node-Daemon
  PR #14. The GATT introduction exchange itself (connectable advertising +
  reading the peer's introduction blob) is the remaining app-side piece.
