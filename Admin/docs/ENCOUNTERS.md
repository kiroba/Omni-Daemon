# Encounters (daemon v8.29.0, Bluetooth sightings v8.35.0, pre-alpha)

"StreetPass"-style meetings: two Omni nodes on the same network and the same mesh, both opted in, swap a
small signed card with a display name the first time they meet, remember when they met, and then sync
their feeds. Everything runs over the LAN path the daemon already has (UDP `:9101` beacons, TCP `:5005`).

**Off by default.** Nothing new is sent or stored until the owner turns it on with a display name.

## Privacy model (Keith's rule)

No personal or identifying data except a display name, and the display name crosses only on a first
in-person meeting.

| | Sent | Stored (this device only) |
| --- | --- | --- |
| Beacon | `enc`: 128-bit random id from `secrets.token_hex`, rotated every 15 min, only while encounters are on | - |
| Handshake | Card-key proof (`card_pubkey`, `ts`, `sig`), no name | - |
| First meeting | Card: `{schema: 1, display_name, card_pubkey, ts, sig}`, only to a peer that proved its key and doesn't know us yet | The peer's card, `first_met`, `last_met` (ms), `meet_count` |
| Later meetings | Proofs only (no name) | `last_met`; `meet_count` +1 after a 30-minute gap |

Never sent or stored in an encounter record: IP address, port, location, device model, phone number,
email, contacts, or the node key. The store is `~/.omni/encounters.json` (owner-only, override with
`OMNI_ENCOUNTERS_FILE`); the card key is a **separate** Ed25519 key in
`~/.omni/encounter_card_ed25519.key`, so a card can't be matched to the node id that signs events.

- Display names are NFC-normalised, control/format/private-use characters (zero-width, bidi overrides)
  are dropped, whitespace is collapsed, 1-32 characters. A name with `@` or 7+ digits is refused, so it
  can't carry an email address or phone number. A received card must already be in that form.
- Cards are not chain events: they never enter the event DB, never relay or sync onward (gossip,
  catch-up), and never appear in `/api/events/feed`.
- Peer addresses are needed to run a handshake and the catch-up. They live in memory only (rate-limit
  tables) and are gone on restart.
- `/p2p/encounter` keeps the existing gates: mesh header (403 otherwise), discovered/known peers only,
  8 KB body cap, and the beacon itself must pass the mesh and signature/allowlist checks first.
- A client proof is signed over the server's current beacon id, so a captured proof can't be replayed to
  another node; the server's proof is signed over the client's card key.

### Trade-off: the beacon still carries `node_id`

Open beacons have carried the node's Ed25519 public key (`node_id`) since v8.9: the beacon signature, the
trusted-keys allowlist (`OMNI_TRUSTED_KEYS_FILE`) and peer bookkeeping need it. Removing it would break
discovery for every existing node, so v8.29.0 leaves it in. That means anyone on the same Wi-Fi can still
recognise a node across `enc` rotations by `node_id`. The rotating `enc` id adds no new linkability, and the
encounter card uses a different key, but true unlinkability needs the quiet mesh (v8.24, beacons are only
an HMAC token) or a future beacon format. Encounters do not run in quiet mode yet (no open beacons there).

## API (loopback `:5000`, plus the local token when `OMNI_LOCAL_TOKEN=1`; never over remote hub)

| Call | Body / answer |
| --- | --- |
| `GET /api/encounters` | `{enabled, display_name, count, encounters: [{id, display_name, card_pubkey, first_met, last_met, meet_count}], handshakes: {ok, failed, cards_received}, healing: {runs, rate_limited, last_at, last_stored, last_pushed, last_ok}}` |
| `POST /api/encounters/settings` | `{"enabled": true, "display_name": "Kiro"}` (either key). Turning on needs a name. 400 on a bad name or unknown key |
| `DELETE /api/encounters/<id>` | Forget one (`id` = 16 hex). 404 if unknown |
| `DELETE /api/encounters` | Forget everyone: `{"forgotten": n}` |

DELETE is not listed in the CORS preflight answer, so a web page can't send it. node-health lists
`"encounters"` in `features`.

Peer endpoint: `POST :5005/p2p/encounter`. Round 1 `{schema, hello}` → `{hello, need_card}`. Round 2
(only when a card is missing on either side) `{schema, hello, card?, want_card}` → `{hello, need_card, card?}`.
A node with encounters off answers 404 and stores nothing.

## Bluetooth encounters (daemon v8.35.0, Omni Node 0.6.6+)

Two phones with **no shared Wi-Fi**. The phone shell owns the Bluetooth radio; the daemon owns the id and
the handshake.

1. While encounters are on, Omni Node asks `GET /api/encounters/ble` and advertises the answer as a
   **separate, non-connectable** BLE advertisement: service UUID `0xFFA3`, service data = `0x01` (frame
   version) + the 16 raw bytes of the rotating `enc` id (the same id the open UDP beacon carries). 28 bytes,
   fits the legacy 31-byte advert. It carries no node key bytes, node id, card key, name or device data.
   The phone restarts the advertisement whenever the id rotates, so the Bluetooth random address changes
   with it (on stacks that give each advertising set a new address). Encounters off → `enabled: false`, no id,
   and the phone stops advertising.
2. Phones scanning for `0xFFA3` report what they heard: `POST /api/encounters/ble/sightings`
   `{"seen": ["<32 hex>", ...]}` (at most 32). The daemon keeps `enc → last seen` **in memory only** (bounded,
   2 rotations + 60 s), ignores its own ids, and never stores or logs a Bluetooth address.
3. A sighting has no IP address, so the daemon finishes the meeting over whatever transport already reaches
   a candidate peer: fresh radio peers (Wi-Fi Aware data paths handed in by the phone), nodes met over a BLE
   introduction (v8.33, their endpoints inside the dial window), then fresh LAN peers. It runs the existing
   `POST :5005/p2p/encounter` handshake with the client hello bound to the sighted id, at most 6 candidates per
   pass (`OMNI_BLE_ENC_PROBE_MAX`), each (id, address) at most once per `OMNI_ENCOUNTER_RETRY_S`. Only the node
   whose current/previous id matches accepts the hello (everyone else answers 401), so a sighting can't be
   completed by the wrong node. Success = the same record + rate-limited catch-up as a LAN meeting.

| Call (loopback `:5000` + local token) | Body / answer |
| --- | --- |
| `GET /api/encounters/ble` | `{enabled, enc, service_uuid: "0000FFA3-…", service_data_hex: "01"+enc, rotate_s, expires_in_s}`; off: `enabled: false, enc: null, service_data_hex: ""` |
| `POST /api/encounters/ble/sightings` | `{"seen": [enc, ...]}` → `{kept, ignored, pending, candidates, resolving}`. 409 while encounters are off (and sightings are dropped), 400 on a bad body |

`GET /api/encounters` gains `ble: {sightings, reports, kept, ignored, probes, resolved, last_resolved_at}`
(counts only). node-health lists `"ble_encounters"` in `features`.

**Limits (honest):**
- Since v8.36.0 neither radio hands out a key: the GATT introduction runs only after a mutual pairing proof
  (BLE_DISCOVERY.md, "The introduction handshake") and the Wi-Fi Aware publish carries a rotating resolvable
  token instead of the node key. Encounters (strangers by design) still reach each other only through the
  0xFFA3 id and an IP path, never through those two.
- Bluetooth only *finds* the peer. If no transport reaches it (no Wi-Fi Aware data path, no common network,
  no earlier BLE introduction endpoints), the sighting stays pending until it expires; nothing is exchanged.
- A wrong candidate sees our card-key hello (a signed proof, no name), same as any same-mesh peer on the LAN.
- The `0xFFA0` advertisement no longer carries node key bytes (v8.35.0, see BLE_DISCOVERY.md): it is a
  rotating token only paired peers resolve, and it is off with no pairing. **While encounters are on, both
  adverts run** (0xFFA0 for paired introductions, 0xFFA3 for encounters). On a phone that can run only one
  advertisement, `0xFFA3` wins: when it fails with "too many advertisers", Omni Node stops `0xFFA0` until
  encounters are turned off. Neither advert carries a stable identifier.
- Not yet run on real phones (see the Omni-Node-Daemon PR).

## Paired phones met over Bluetooth (daemon v8.36.3)

Encounters above are strangers. Two phones that are **paired** (QR or code) go quiet once paired (auto quiet
mode: no open beacons), so the stranger handshake never runs between them. They meet through the GATT
introduction instead (BLE_DISCOVERY.md): after a mutual pairing proof each side hands the other its signed
introduction, which lands in the BLE met store (`~/.omni/ble_met.json`).

- `GET /api/encounters` adds `introduced: [{id, display_name, via: "bluetooth", paired, first_met, last_met}]`
  (ms; 16-hex `id`, never the node key), `introduced_count`, `paired` (number of pairings) and `quiet`.
  Feature `encounters_introduced`. The name is the one the peer introduced itself with, else the pairing name.
- The shared Omni Node core lists these under "People you met" next to stranger cards. With pairings but no
  completed introduction the empty text says what still has to happen (`ENC_NONE_PAIRED`); while encounters
  are on in quiet mode the status line adds `ENC_QUIET_NOTE`. A pairing alone is never listed as a meeting.
- `DELETE /api/encounters/<id>` forgets either kind; `DELETE /api/encounters` forgets both.
- Fixed with it: the last client answer of `POST /api/ble/intro` was `done: true, close: true`. Omni Node
  reads `close` as a refusal, so it dropped M5 and logged `client_refused (http_200)` (Dec 27 field test):
  the server phone never got the client's introduction. It is now `done: true, close: false`.

## Swarm healing

After every successful handshake (a new meeting, a rotated id, or a known peer coming back after a gap) the
node runs the existing negentropy catch-up (`/p2p/reconcile` + `/p2p/events`, v8.8) with that one peer:
pull what we lack (every event re-verified), push what they lack. At most once per peer per 5 minutes; it
shares the catch-up lock with the periodic run. New posts keep flowing through the existing gossip relay;
there is no new feed format.

## Settings (env, mostly for tests)

| Env | Default | |
| --- | --- | --- |
| `OMNI_ENCOUNTER_ROTATE_S` | 900 | beacon `enc` rotation |
| `OMNI_ENCOUNTER_CATCHUP_GAP_S` | 300 | healing rate limit per peer |
| `OMNI_ENCOUNTER_RETRY_S` | 60 | min gap between handshake attempts per address |
| `OMNI_ENCOUNTER_MEET_GAP_S` | 1800 | gap that counts as a new meeting |
| `OMNI_BLE_ENC_PROBE_MAX` | 6 | candidates tried per Bluetooth-sighted id per pass |
| `OMNI_OPEN_BEACON_TARGETS` | - | extra unicast `host:udpport` targets for open beacons (labs, tests, Wi-Fi that drops broadcast) |

## Not done yet

- **Bluetooth finds, but doesn't carry.** Since v8.35.0 phones can discover each other's rotating id over BLE,
  but the handshake itself still needs an IP path (Wi-Fi Aware, a common network, a hotspot). A card exchange
  over GATT is not built.
- **Untested on real phones.** Verified with two daemons on one machine over loopback
  (`tests/test_encounters.py`); not on Android, real Wi-Fi, or client-isolating access points.
- App UI: the shared Omni Node core (v8.31.0) has a "People you met" section (switch, display name, list,
  Forget / Forget everyone) that the desktop shell renders; the Android shell renders it from Omni Node 0.5.4.
  KickBack has none yet.
- Not in quiet mode (see the trade-off above).
- No blocking list: forgetting someone means the card comes back if you meet again while encounters are on.
