#!/usr/bin/env python3
"""
==============================================================================
OMNIVERSE LIVE LOCAL DAEMON ENGINE [v8.17.0 - Hardened Mesh Spine]
==============================================================================
Architecture:
- Port 9100 (127.0.0.1): Node Health Telemetry & Agent Cache
- Port 5000 (127.0.0.1): Local IPC Event Gateway (loopback-only bind; GET /api/events/feed lists events)
- Port 5005 (0.0.0.0): P2P Network Sync Gateway (Signed Envelopes, Hash Verified)
- Port 9101 (0.0.0.0): UDP Subnet Discovery Broadcaster/Listener (Advertises 5005)
Mesh name (OMNI_MESH_ID, default "dev"): beacons and /p2p/sync requests carry it; other meshes are ignored/403.
Remote hub (opt-in, v8.7.0): OMNI_HUB_REMOTE=1 + OMNI_HUB_BIND=<ip> also serves the app endpoints
(feed, append, stats, node-health) on that address. Non-loopback requests need
"Authorization: Bearer <token>" (token in ~/.omni/hub_token) and remote posts must carry the phone's
own Ed25519 signature. See Admin/docs/REMOTE_HUB.md.
Catch-up sync (v8.8.0): on startup, when a new peer is discovered and every OMNI_CATCHUP_INTERVAL
seconds, the node reconciles its event set with its peers (negentropy v1 range-based set
reconciliation over POST /p2p/reconcile on :5005), fetches only the events it lacks (POST
/p2p/events) and pushes the ones the peer lacks (POST /p2p/sync). Fetched events go through the same
hash/signature/allowlist checks as /p2p/sync. See Admin/docs/CATCHUP_SYNC.md.
Windows (v8.8.1): console output is forced to UTF-8 (redirected output can't crash on the banner),
~/.omni and hub_token get an owner-only ACL via icacls, and the TCP ports are bound with
SO_EXCLUSIVEADDRUSE so a second daemon fails fast instead of sharing them.
Bug reports (v8.9.0): POST :5000/api/bugs/report stores a tester's report (JSON, max 8 KB, required
"what_happened") as a node-signed chain event with action "bug_report"; GET :5000/api/bugs/list
(loopback only) lists them newest first. The POST is also allowed in remote hub mode with the bearer
token. Admin/omnimind_bug_triage_utility.py verifies and groups them. See Admin/docs/BUG_REPORTS.md.
Omni Credits TEST ledger (v8.10.0): closed-loop test credits (no cash value) stored as node-signed
"credit_entry" chain events; balances are replayed from those entries, never kept in a table. Each new
pubkey gets a one-time 1,000-credit welcome grant. GET :5000/api/credits/balance?pubkey=,
GET /api/credits/history?pubkey=&limit=, POST /api/credits/transfer, POST /api/credits/grant (admin).
All loopback only. Treasury fee: OMNI_TREASURY_FEE_BPS (default 0). See Admin/docs/CREDITS_LEDGER.md.
OmniCast signaling (v8.11.0): POST :5000/api/signal/send and GET /api/signal/poll are an in-memory
WebRTC signaling mailbox (offer/answer/ice/hangup/ring). Every message is Ed25519-signed by its sender,
ts within +/-120 s, max 16 KB, 64 queued per recipient, expires after 60 s, removed on delivery, never
stored in the event log or logged. Polls are signed by the recipient. GET /api/signal/ice-config returns
STUN plus time-limited TURN REST credentials (OMNI_TURN_URLS + OMNI_TURN_SECRET). Same gate as the
other hub endpoints (loopback, or bearer token in remote hub mode). See Admin/docs/OMNICAST_SIGNALING.md.
Telemetry summary (v8.12.0): GET :5000/api/telemetry/summary returns aggregate counts only (protocols,
security, finance, users, services) for the Mesh Monitor app. In-memory counters reset on restart; no
message contents, no keys beyond 12-char pubkey prefixes, no IPs. Same gate as the other hub endpoints.
See Admin/docs/TELEMETRY_SUMMARY.md.
Request bodies (v8.12.1): every :5000 POST accepts a Content-Length body or a "Transfer-Encoding: chunked"
body (what Dart's HttpClient sends when contentLength isn't set). Before this, a chunked append was read
as "{}" and stored as an EMPTY "USER_ACTION" event with status SUCCESS: every KickBack post ever sent to
a daemon arrived that way. /api/events/append now answers 400 for an empty body. See
Admin/docs/REQUEST_BODIES.md.
Profiles, contact cards, invites (v8.13.0): POST :5000/api/profile/update stores a profile event signed
by the PERSON's key (author = their pubkey, the hub only verifies; per-key rate limit); GET
/api/profile?pubkey= and /api/profile/list read the latest one per key. POST /api/contacts/verify
checks a signed contact card / "omni://contact?c=" QR; GET /api/hub/card is a node-signed "join this
hub" card (no token in it); POST /api/invites/create + GET /api/invites/redeem?code= map a short code
to a contact card for up to 7 days. All allowed in remote hub mode with the bearer token. See
Admin/docs/PROFILES_AND_CONTACTS.md.
Comments + reactions (v8.14.0): POST :5000/api/social/comment and /api/social/react take person-signed
events keyed to a post id (the app_event_id KickBack shows); GET /api/social/thread?post_id= returns the
comments and reaction counts, GET /api/social/counts?post_ids=a,b returns per-post counts for a feed.
Reactions toggle (latest signed ts per person+post+reaction wins). Remote hub allowed with the bearer
token. See Admin/docs/SOCIAL.md.
Social profile import (v8.23.0): POST :5000/api/profile/social-import takes a person-signed
PROFILE_SOCIAL_IMPORT event from kiroba/Continuity-Engine (blind-hashed contacts only, max 500 per
event, 128 KB body). /api/events/append refuses that action. See Admin/docs/SOCIAL_IMPORT.md.
Quiet mesh (v8.24.0): pairing, private beacons, stealth :5005. Loopback :5000/api/pair/* makes a
short-lived offer (6-digit code + QR payload) and accepts one (code over the LAN, or a pasted/scanned
payload); the two nodes swap keys over :5005 in a code-authenticated X25519 exchange and remember each
other in ~/.omni/paired_peers.json (0600). Once paired (OMNI_QUIET_MESH=auto, the default; "on" = always,
"off" = old behavior), beacons carry only nonce + HMAC(mesh key, epoch || nonce) sent to RFC1918 directed
broadcasts, and :5005 closes the connection without a byte for anyone who hasn't completed the signed
challenge-response, with a per-IP token bucket and a temporary block after repeated failures. Unpaired
nodes behave exactly as before. See Admin/docs/QUIET_MESH.md.
Signed credit transfers (v8.15.0): POST :5000/api/credits/send takes a transfer signed by the "from"
key (kinds transfer/purchase/tip, optional ref such as a post id, unique nonce, ts within 10 min). The
signature, nonce and ts are stored inside the ledger entry and re-verified on every replay; a reused
nonce is refused (identical retry -> ALREADY_APPLIED), so a signed transfer can't be spent twice on
this node. send/balance/history are allowed in remote hub mode; OMNI_CREDITS_REQUIRE_SIGNED=1 turns
off the unsigned loopback /api/credits/transfer. Still TEST credits, still one ledger per node. See
Admin/docs/CREDITS_LEDGER.md.
App check-ins (v8.16.0): POST :5000/api/telemetry/app-checkin takes a check-in signed by the app's key
(app, version, platform, consent version/accepted, crash count + exception type since the last one).
The hub keeps a salted key hash, never the key, IP or crash text; aggregates appear in
/api/telemetry/summary (users.app_checkins, services.app_crashes). Remote hub allowed. See
Admin/docs/APP_TELEMETRY.md.
Signal poll epoch (v8.17.0): the mailbox cursor restarts at 0 when the hub restarts, so a client
holding an old cursor used to drop new messages as "already received". Poll/send answers now carry
"epoch" (random per hub run); a poll whose epoch differs, or whose since is beyond the current cursor,
is treated as since=0 and answers "cursor_reset": true. See Admin/docs/OMNICAST_SIGNALING.md.
Live Persona Engine (v8.25.0): /api/lpe/{profile,plaza,vibe,progress,vote,reputation} on :5000 (and
loopback-only /api/lpe/quarantine). Avatars, idle progress, vibe boosts and reputation votes are
person-signed lpe_* chain events; state and a pre-alpha EigenTrust-style trust score are replayed from
them by Admin/omni_lpe.py (lazy-loaded). See Admin/docs/LPE_API.md.
Omni Node shared core (v8.27.0): GET /api/node/ui + POST /api/node/action + POST /api/wan/config on :5000,
loopback + local token only. Admin/omni_node_core.py builds the Node screen for Android, desktop and later
iOS (lazy-loaded). See Admin/docs/NODE_SHARED_CORE.md.
OmniMind world library (v8.26.0): /api/omnimind/{world,world/{id},request,requests,signal,flag} on :5000
(and loopback-only /api/omnimind/{review,approve,reject,fulfil}), plus the local Zodiac NPC generator at
/api/v1/omnimind/generate-asset. Lore, places, NPCs, quests, items and asset refs are signed, versioned
omnimind_* chain events replayed by Admin/omni_omnimind.py (lazy-loaded). OMNI_OMNIMIND_ROLE=full nodes
fulfil requests. Human Feed Policy: payloads tagged feed_injectable=false are refused outside omnimind_*
and left out of /api/events/feed. See Admin/docs/OMNIMIND_WORLD.md.
Game match results (v8.28.0): POST /api/games/match + GET /api/games/matches on :5000 (same gate as every
:5000 path: loopback + local token, or remote hub + bearer). A match summary (e.g. Plaza Brawler's
MatchShare.payloadFrom) is stored as a signed game_match chain event: node-signed for a bare summary, or
the player's own Ed25519 signature when the app sends a signed envelope. Relayed and caught up like other
events, kept out of /api/events/feed. node-health lists "games_match" in "features".
Encounters (v8.29.0): opt-in (default off) "StreetPass"-style meetings over the LAN path. Open beacons carry
a random encounter id rotating every 15 min; same-mesh peers swap a signed display-name card on first meeting
over POST :5005/p2p/encounter, stored locally only (card, first/last met, count; no IP, location or device
data), never gossiped or in the feed. Each meeting triggers a rate-limited catch-up with that peer.
Loopback :5000 /api/encounters (GET, DELETE), /api/encounters/settings (POST), /api/encounters/<id> (DELETE).
node-health lists "encounters" in "features". See Admin/docs/ENCOUNTERS.md.
BLE encounters (v8.35.0): loopback GET /api/encounters/ble hands the phone shell the rotating enc id framed
for a 0xFFA3 Bluetooth advertisement (no key, node id or name in it); POST /api/encounters/ble/sightings takes
the enc ids it heard (memory only) and finishes the meeting with the existing /p2p/encounter handshake over
whatever transport already reaches a candidate peer. Feature "ble_encounters".
BLE private discovery (v8.35.0): the 0xFFA0 advert no longer carries the node key. Loopback GET /api/ble/advert
gives a rotating resolvable token (HKDF "OMNI_BLE_RPA_V1" of each pairing's mesh key, ~15 min + jitter, frame
version 0x02); POST /api/ble/nearby resolves heard tokens against paired keys only. Feature "ble_rpa".
BLE introduction handshake (v8.36.0): GET /api/ble/introduction is gone; the GATT exchange runs through loopback
POST /api/ble/intro - nonces both ways, the client proves the pairing first (HMAC keyed by HKDF "OMNI_BLE_INTRO_V1"
of the pairing's mesh key), then the server, and only then do introductions move, AES-GCM-sealed under a session
key from both nonces. Protocol byte INTRO_VERSION (0x03); anything else fails closed. Feature "ble_intro_v3".
Wi-Fi Aware (v8.36.0): GET /api/radio/aware-token + POST /api/radio/aware-resolve; the publish carries a resolvable
token (HKDF "OMNI_AWARE_RPA_V1"), never the key; POST /api/sync/peers takes {"rpa"} for wifi_aware. Feature "aware_rpa".
Aware passphrase (v8.36.1): POST /api/radio/aware-psk {"peer", "own"} (loopback + local token, always) gives the
data-path passphrase HKDF(mesh key, "OMNI_AWARE_PSK_V1") bound to both tokens; unknown peers get 404. Feature "aware_psk".
See Admin/docs/BLE_DISCOVERY.md.
See Admin/docs/GAMES_MATCH.md.
Peer update cache (v8.30.0): Admin/omni_updates.py keeps the newest verified Omniverse update manifest
(Ed25519 over canonical JSON, key pinned to the release workflow's OMNI_OTA_PUBKEY; no downgrade) and the
release files it lists, stored by SHA-256 only after the hash matches (~/.omni/updates, LRU under
OMNI_UPDATE_CACHE_MB). Loopback :5000 GET /api/updates/manifest, /api/updates/file/<sha256> (Range; cache,
else a paired peer, else GitHub) and /api/updates/status; :5005 GET /p2p/updates/manifest and
/p2p/updates/file/<sha256> serve the cache only, inside a signed quiet-mesh session. node-health "updates",
feature "peer_updates". See Admin/docs/PEER_UPDATES.md.
==============================================================================
"""

import os
import re
import sys
import time
import json
import sqlite3
import hashlib
import hmac
import secrets
import subprocess
from omni_signing import (load_or_create_key, pubkey_hex, sign_event, verify_event,
                          canonical_event_bytes, now_ms, load_trusted_keys, is_trusted,
                          sign_lpe_profile, TRUSTED_KEYS_ENV)
import omni_negentropy as neg
import omni_wan
import omni_relay
import omni_quiet_mesh as qm
import omni_ble_discovery_engine as ble_engine

# BLE proximity sightings (v8.32.0): reported by the node radio layer to
# POST /api/ble/nearby, kept in memory only. Hints, never peers.
BLE_NEARBY = ble_engine.BleNearbyRegistry()
# BLE introductions (v8.33.0): full-key, signature-verified meetings handed in
# via POST /api/ble/met after a GATT exchange. Persistent (ble_met_path()),
# never on the radio-peer TTL. Bound to its file at startup.
BLE_MET = ble_engine.BleMetStore()
# BLE resolvable token (v8.35.0): what the 0xFFA0 advert carries instead of a key prefix.
# Keyed per pairing (HKDF of the pairing's mesh key); see GET /api/ble/advert.
BLE_RPA = ble_engine.RpaAdvert()
# v8.36.0: GATT introduction handshake (mutual pairing proof before any identity moves) and the
# Wi-Fi Aware publish token (same frame shape, its own HKDF label).
BLE_INTRO = ble_engine.BleIntro()
BLE_AWARE = ble_engine.RpaAdvert()
import omni_updates as upd
import io
import collections
import ipaddress
import threading
import socket
import socketserver
import urllib.request
import urllib.error
import urllib.parse
import http.client
from pathlib import Path
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler

VERSION = "8.37.0"
# v8.28.0: optional features this node serves, listed in GET :9100/api/v1/telemetry/node-health "features"
# so an app can probe one without trial requests. Older nodes have no "features" key (treat as []).
NODE_FEATURES = []
def _env_port(name: str, default: int) -> int:
    """Port override (e.g. to run two nodes on one machine for tests). Bad values fall back."""
    raw = os.environ.get(name, "").strip()
    return int(raw) if raw.isdigit() and 0 < int(raw) < 65536 else default

TELEMETRY_PORT = _env_port("OMNI_TELEMETRY_PORT", 9100)
CONTINUITY_IPC_PORT = _env_port("OMNI_IPC_PORT", 5000)
P2P_SYNC_PORT = _env_port("OMNI_P2P_PORT", 5005)
UDP_DISCOVERY_PORT = _env_port("OMNI_UDP_PORT", 9101)
OMNIMIND_MAX_PAYLOAD = 64 * 1024
OMNIMIND_STALE_SECONDS = 15.0

IPC_HOST = "127.0.0.1"
P2P_HOST = "0.0.0.0"
MAX_PAYLOAD_SIZE = 5 * 1024 * 1024  # 5 MB Strict Cap
# Set OMNI_LEGACY_FLOAT_TS=1 while any peer still runs a pre-8.5.1 daemon: those peers only
# understand float "timestamp", so events this node stamps itself would 401 there.
LEGACY_FLOAT_TS = os.environ.get("OMNI_LEGACY_FLOAT_TS", "").strip() in ("1", "true", "yes")
# Events stamped further ahead than this are rejected (clock skew allowance). OMNI_MAX_FUTURE_SKEW_S.
try:
    MAX_FUTURE_SKEW_S = float(os.environ.get("OMNI_MAX_FUTURE_SKEW_S", "600"))
except ValueError:
    MAX_FUTURE_SKEW_S = 600.0
DB_WRITE_LOCK = threading.Lock()   # serializes read-head + insert (see process_and_store_event)

# Mesh name: keeps dev and production meshes apart (defense in depth next to the trusted-keys
# allowlist). It travels in UDP beacons and in the X-Omni-Mesh header on /p2p/sync. It is NOT part
# of the signed canonical event, so signatures and the Dart interop vectors are unchanged.
MESH_ID_ENV = "OMNI_MESH_ID"
MESH_HEADER = "X-Omni-Mesh"
DEFAULT_MESH_ID = "dev"
_MESH_ID_RE = re.compile(r"[a-z0-9-]{1,32}")

def load_mesh_id(value=None) -> str:
    """Returns the mesh id from `value` or $OMNI_MESH_ID (unset/empty -> "dev").
    Raises ValueError unless it is 1-32 chars of [a-z0-9-]."""
    if value is None:
        value = os.environ.get(MESH_ID_ENV, "")
    value = value.strip()
    if not value:
        return DEFAULT_MESH_ID
    if not _MESH_ID_RE.fullmatch(value):
        raise ValueError(f"{MESH_ID_ENV}={value!r} is invalid: use 1-32 chars of a-z, 0-9 and '-'")
    return value

# --- Remote hub (opt-in) --------------------------------------------------------------------------
# Off by default: :9100 and :5000 stay on 127.0.0.1 exactly as before. With OMNI_HUB_REMOTE=1 the app
# endpoints also listen on OMNI_HUB_BIND (e.g. the phone's Tailscale 100.x IP, or 0.0.0.0), and every
# non-loopback request must send "Authorization: Bearer <token>".
HUB_REMOTE_ENV = "OMNI_HUB_REMOTE"
HUB_BIND_ENV = "OMNI_HUB_BIND"
HUB_TOKEN_FILE_ENV = "OMNI_HUB_TOKEN_FILE"
HUB_REMOTE = os.environ.get(HUB_REMOTE_ENV, "").strip().lower() in ("1", "true", "yes")
HUB_BIND = os.environ.get(HUB_BIND_ENV, "").strip() or "127.0.0.1"
# Paths a remote (authenticated) app may use. Everything else stays loopback-only
# (e.g. POST /api/omnimind/telemetry, the local agent's cache).
REMOTE_GET_PATHS = {"/api/events/feed", "/api/events/stats", "/api/events/list", "/api/v1/telemetry/node-health",
                    "/api/signal/poll", "/api/signal/ice-config", "/api/telemetry/summary",
                    "/api/profile", "/api/profile/list", "/api/hub/card", "/api/invites/redeem",
                    "/api/social/thread", "/api/social/counts", "/api/credits/balance", "/api/credits/history"}
REMOTE_POST_PATHS = {"/api/events/append", "/api/bugs/report", "/api/signal/send",
                     "/api/profile/update", "/api/contacts/verify", "/api/invites/create",
                     "/api/social/comment", "/api/social/react", "/api/credits/send",
                     "/api/telemetry/app-checkin", "/api/ble/nearby", "/api/ble/met", "/api/profile/social-import"}
_APP_ENVELOPE_KEYS = ("app_event_id", "app_author_pubkey", "app_signature", "app_previous_hash",
                      "app_ts", "app_timestamp")

# Local token (v8.19.0, opt-in). On a PC, loopback means the owner. On a phone every installed app can
# reach 127.0.0.1, so the Android node app sets OMNI_LOCAL_TOKEN=1: then loopback requests to the app
# ports (:5000, :9100) must also send "X-Omni-Local-Token: <token>" (token in ~/.omni/local_token,
# owner-only, or OMNI_LOCAL_TOKEN_FILE). The node app hands it only to Omni apps signed with its key.
# P2P :5005 is unchanged (mesh header + signatures).
LOCAL_TOKEN_ENV = "OMNI_LOCAL_TOKEN"
LOCAL_TOKEN_FILE_ENV = "OMNI_LOCAL_TOKEN_FILE"
BLE_MET_FILE_ENV = "OMNI_BLE_MET_FILE"
LOCAL_TOKEN_HEADER = "X-Omni-Local-Token"
LOCAL_TOKEN_REQUIRED = os.environ.get(LOCAL_TOKEN_ENV, "").strip().lower() in ("1", "true", "yes")

# Catch-up sync (v8.8.0). Peers come from UDP discovery (same mesh) plus OMNI_SYNC_PEERS, a
# comma-separated list of host:port P2P endpoints (needed over Tailscale, where beacons don't reach).
SYNC_PEERS_ENV = "OMNI_SYNC_PEERS"
CATCHUP_INTERVAL_ENV = "OMNI_CATCHUP_INTERVAL"            # seconds between periodic runs; 0 = off
CATCHUP_STARTUP_DELAY_ENV = "OMNI_CATCHUP_STARTUP_DELAY"  # seconds after start before the first run
CATCHUP_PUSH_ENV = "OMNI_CATCHUP_PUSH"                    # 0 = only pull; default pushes too
RECONCILE_MAX_ROUNDS = 32
FETCH_BATCH = 200
FETCH_MAX_RESPONSE = 4 * 1024 * 1024
_EVENT_ID_RE = re.compile(r"0x[0-9a-f]{64}")
_PEER_HOST_RE = re.compile(r"[A-Za-z0-9.\-:\[\]]{1,255}")

def _env_float(name: str, default: float) -> float:
    try:
        return max(0.0, float(os.environ.get(name, "").strip() or default))
    except ValueError:
        return default

def parse_sync_peers(value=None) -> list:
    """OMNI_SYNC_PEERS="100.64.0.7:5005,laptop.tailnet.ts.net" -> [("100.64.0.7", 5005), ...].
    Port defaults to 5005. Raises ValueError on a malformed entry (never silently drops a peer)."""
    if value is None:
        value = os.environ.get(SYNC_PEERS_ENV, "")
    peers = []
    for raw in value.split(","):
        entry = raw.strip()
        if not entry:
            continue
        host, port = entry, P2P_SYNC_PORT
        if entry.count(":") == 1:
            host, _, port_s = entry.partition(":")
            if not port_s.isdigit() or not 0 < int(port_s) < 65536:
                raise ValueError(f"{SYNC_PEERS_ENV}: bad port in {entry!r}")
            port = int(port_s)
        if not _PEER_HOST_RE.fullmatch(host):
            raise ValueError(f"{SYNC_PEERS_ENV}: bad host in {entry!r}")
        peers.append((host, port))
    return peers

RADIO_PEER_TTL = 120.0          # seconds a handed-in radio peer stays known without a refresh
RADIO_PEER_MAX = 64
RADIO_TRANSPORTS = {"ble", "wifi_aware", "lan", "manual"}
_RADIO_HOST_RE = re.compile(r"[A-Za-z0-9.\-:%_]{1,255}")   # allows IPv6 scope ids (fe80::1%aware_data0)

def peer_url(host: str, port: int, path: str) -> str:
    """http URL for a peer; IPv6 literals (Wi-Fi Aware data paths are IPv6) go in brackets."""
    h = host.strip("[]")
    if ":" in h:
        h = "[" + h.replace("%", "%25") + "]"
    return f"http://{h}:{int(port)}{path}"

def add_radio_peer(data: dict) -> tuple:
    """Validates and stores a peer handed in by a local app. Returns (response, status)."""
    if not isinstance(data, dict):
        return {"status": "ERROR", "message": "body must be a JSON object"}, 400
    host = str(data.get("host") or "").strip().strip("[]")
    transport = str(data.get("transport") or "manual").strip().lower()
    try:
        port = int(data.get("port") or P2P_SYNC_PORT)
    except (TypeError, ValueError):
        return {"status": "ERROR", "message": "port must be a number"}, 400
    if not host or not _RADIO_HOST_RE.fullmatch(host):
        return {"status": "ERROR", "message": "host missing or malformed"}, 400
    if not 0 < port < 65536:
        return {"status": "ERROR", "message": "port out of range"}, 400
    if transport not in RADIO_TRANSPORTS:
        return {"status": "ERROR", "message": f"transport must be one of {sorted(RADIO_TRANSPORTS)}"}, 400
    if (_is_loopback(host) or host == LOCAL_IP) and port == P2P_SYNC_PORT:
        return {"status": "ERROR", "message": "that is this daemon"}, 400
    node_hash = str(data.get("node_hash") or "")[:66]
    now = time.time()
    key = (host, port)
    if transport == "wifi_aware" and data.get("rpa") is not None:
        # v8.36.0: an Aware peer comes with its resolvable token, never a key; it must be a pairing.
        node_hash = _aware_resolve(str(data.get("rpa"))) or ""
        if not node_hash:
            with STATE.lock:
                prev = STATE.radio_peers.get(key)
            if not prev or prev.get("transport") != "wifi_aware" or not prev.get("node_hash"):
                return {"status": "ERROR", "message": "not a paired peer"}, 403
            node_hash = prev["node_hash"]            # token rotated since; keep the earlier resolution
    with STATE.lock:
        for k in [k for k, v in STATE.radio_peers.items() if now - v["last_seen"] > RADIO_PEER_TTL]:
            del STATE.radio_peers[k]
        is_new = key not in STATE.radio_peers
        if is_new and len(STATE.radio_peers) >= RADIO_PEER_MAX:
            return {"status": "ERROR", "message": "too many radio peers"}, 429
        STATE.radio_peers[key] = {"transport": transport, "node_hash": node_hash, "last_seen": now}
    TELEMETRY.inc("radio_peer_new" if is_new else "radio_peer_refresh")
    if is_new:
        print(f"[✓] Radio peer via {transport}: {host}:{port}", flush=True)
        STATE.catchup_wake.set()   # sync with it now, not at the next interval
    return {"status": "OK", "new": is_new, "peer": f"{host}:{port}", "ttl_s": int(RADIO_PEER_TTL)}, 200

def radio_peers_fresh() -> list:
    """[(host, port, info)] handed in within RADIO_PEER_TTL."""
    now = time.time()
    with STATE.lock:
        return [(h, p, dict(v)) for (h, p), v in STATE.radio_peers.items() if now - v["last_seen"] <= RADIO_PEER_TTL]

def hub_token_path() -> Path:
    override = os.environ.get(HUB_TOKEN_FILE_ENV, "").strip()
    return Path(override) if override else Path.home() / ".omni" / "hub_token"

IS_WINDOWS = os.name == "nt"

def force_utf8_console(streams=None):
    """Makes stdout/stderr UTF-8 with errors='replace' so the [✓] banner can't raise
    UnicodeEncodeError when Windows redirects output to a cp1252 file or pipe."""
    for stream in (streams if streams is not None else (sys.stdout, sys.stderr)):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError, OSError):
            pass

def _windows_owner_sid() -> str:
    """Current user's SID, e.g. S-1-5-21-..., from `whoami /user`."""
    out = subprocess.run(["whoami", "/user", "/fo", "csv", "/nh"], capture_output=True,
                         text=True, check=True, timeout=10).stdout
    sid = out.strip().split(",")[-1].strip().strip('"')
    if not sid.startswith("S-1-"):
        raise OSError(f"could not read the current user's SID from whoami: {out!r}")
    return sid

def restrict_to_owner(path: Path, is_dir: bool = False, windows: bool = None):
    """Owner-only access. POSIX: chmod 700/600. Windows: chmod is a no-op there, so drop
    inherited ACEs and grant Full Control to the current user's SID only (icacls)."""
    windows = IS_WINDOWS if windows is None else windows
    if not windows:
        os.chmod(path, 0o700 if is_dir else 0o600)
        return
    grant = f"*{_windows_owner_sid()}:" + ("(OI)(CI)F" if is_dir else "F")
    subprocess.run(["icacls", str(path), "/inheritance:r", "/grant:r", grant],
                   capture_output=True, text=True, check=True, timeout=15)

def local_token_path() -> Path:
    override = os.environ.get(LOCAL_TOKEN_FILE_ENV, "").strip()
    return Path(override) if override else Path.home() / ".omni" / "local_token"

def paired_store_path() -> Path:
    override = os.environ.get(qm.STORE_ENV, "").strip()
    return Path(override) if override else Path.home() / ".omni" / "paired_peers.json"


def ble_met_path() -> Path:
    override = os.environ.get(BLE_MET_FILE_ENV, "").strip()
    return Path(override) if override else Path.home() / ".omni" / "ble_met.json"

def load_or_create_local_token(path: Path = None) -> str:
    """Same storage rules as the remote-hub token, separate file (a leaked hub token must not unlock
    loopback, and the other way round)."""
    return load_or_create_hub_token(path or local_token_path())

def check_local_token(header_value, token) -> bool:
    if not token or not header_value:
        return False
    return hmac.compare_digest(str(header_value).strip().encode("utf-8"), token.encode("utf-8"))

def load_or_create_hub_token(path: Path = None) -> str:
    """Returns the persisted remote-hub token, creating it owner-only on first use.
    Permissions are re-tightened on every start, so a token copied in loosely gets locked down."""
    path = path or hub_token_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        restrict_to_owner(path.parent, is_dir=True)   # first, so a new file inherits owner-only
    except (OSError, subprocess.SubprocessError) as e:
        print(f"[!] Could not restrict {path.parent} to the current user: {e}", flush=True)
    tok = None
    if path.exists():
        tok = path.read_text(encoding="utf-8").strip()
        if len(tok) < 32:
            tok = None
    if tok is None:
        tok = secrets.token_urlsafe(32)
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(tok + "\n")
    try:
        restrict_to_owner(path)
    except (OSError, subprocess.SubprocessError) as e:
        if not IS_WINDOWS:
            raise
        print(f"[!] WARNING: could not lock {path} to the current user ({e}). "
              f"Run: icacls \"{path}\" /inheritance:r /grant:r \"%USERNAME%:F\"", flush=True)
    return tok

class OmniHTTPServer(ThreadingHTTPServer):
    """One daemon per port. On Windows SO_REUSEADDR lets a second process bind a port that is
    already listening, so it is off there and SO_EXCLUSIVEADDRUSE is set instead. On POSIX
    SO_REUSEADDR only skips TIME_WAIT (fast restart) and a second bind still fails, so keep it."""
    allow_reuse_address = not IS_WINDOWS

    def server_bind(self):
        if IS_WINDOWS and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        # v8.36.2: http.server.HTTPServer.server_bind also calls socket.getfqdn(host), a reverse-DNS
        # lookup that can hang for many seconds on macOS (0.0.0.0 / ::), so the daemon never reached
        # serve_forever. Nothing reads server_name, so bind like TCPServer and skip the lookup.
        socketserver.TCPServer.server_bind(self)
        self.server_name = str(self.server_address[0])
        self.server_port = self.server_address[1]

class OmniHTTPServer6(OmniHTTPServer):
    """IPv6-only listener (v8.18.0) next to the IPv4 one, so peers on a Wi-Fi Aware data path
    (IPv6 link-local) can reach :5005. V6ONLY keeps IPv4 clients on the IPv4 socket, so their
    addresses stay plain dotted quads for the peer gates."""
    address_family = socket.AF_INET6

    def server_bind(self):
        try:
            self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        except (AttributeError, OSError):
            pass
        super().server_bind()

class P2PServerMixin:
    """v8.24.0: in quiet mode every new :5005 connection first passes the per-IP token bucket and the
    temporary block list. A refused connection is closed before a byte is read or written."""

    def verify_request(self, request, client_address):
        if not quiet_active():
            return True
        ip = str(client_address[0]).split("%", 1)[0]
        if ip.startswith("::ffff:"):
            ip = ip[7:]
        if STATE.p2p_gate.allow(ip):
            return True
        TELEMETRY.inc("p2p_rate_limited")
        return False

class P2PServer(P2PServerMixin, OmniHTTPServer):
    pass

class P2PServer6(P2PServerMixin, OmniHTTPServer6):
    pass

def bind_p2p_ipv6(port: int, handler):
    """Best effort: returns the server, or None when IPv6 is off/unavailable (OMNI_P2P_IPV6=0 disables)."""
    if os.environ.get("OMNI_P2P_IPV6", "1").strip() in ("0", "false", "no") or not socket.has_ipv6:
        return None
    try:
        return P2PServer6(("::", port), handler)
    except OSError as e:
        print(f"[!] IPv6 P2P listener on [::]:{port} not started ({e}); Wi-Fi Aware peers can't reach this node.", flush=True)
        return None

def bind_server(host: str, port: int, handler, cls=None):
    """Binds or exits with a plain message when another process (usually a second daemon) has the port."""
    try:
        return (cls or OmniHTTPServer)((host, port), handler)
    except OSError as e:
        print(f"[X] Port {host}:{port} is already in use ({e}). Is another Omniverse daemon running? "
              f"Stop it first; only one daemon per machine.", flush=True)
        sys.exit(2)

def check_bearer(header_value, token) -> bool:
    """Constant-time check of an "Authorization: Bearer <token>" header."""
    if not token or not header_value:
        return False
    scheme, _, presented = str(header_value).strip().partition(" ")
    if scheme.lower() != "bearer":
        return False
    return hmac.compare_digest(presented.strip().encode("utf-8"), token.encode("utf-8"))

def unwrap_remote_event(data: dict) -> dict:
    """A remote app's post as the event the PHONE signed. Accepts either the signed event itself
    (author_pubkey + signature at top level) or the shape OmniHubClient.appendEvent sends today
    (the app's envelope inside payload as app_*). The daemon never signs on the remote app's behalf."""
    if not isinstance(data, dict):
        raise ValueError("body must be a JSON object")
    if data.get("author_pubkey") and data.get("signature"):
        return data
    payload = data.get("payload")
    if not isinstance(payload, dict) or not payload.get("app_author_pubkey") or not payload.get("app_signature"):
        raise ValueError("remote posts must carry the phone's own signature "
                         "(author_pubkey + signature, or payload.app_author_pubkey + payload.app_signature)")
    inner = {k: v for k, v in payload.items() if k not in _APP_ENVELOPE_KEYS}
    event = {"action": data.get("action", "USER_ACTION"), "author_pubkey": payload["app_author_pubkey"],
             "payload": inner, "previous_hash": payload.get("app_previous_hash"),
             "signature": payload["app_signature"]}
    if "app_ts" in payload:
        event["ts"] = payload["app_ts"]
    elif "app_timestamp" in payload:
        event["timestamp"] = payload["app_timestamp"]
    if payload.get("app_event_id"):
        event["event_id"] = payload["app_event_id"]
    return event

def hub_listen_hosts(remote: bool = None, bind: str = None) -> list:
    """Addresses :9100/:5000 bind to. Default: loopback only. 0.0.0.0 already covers loopback."""
    remote = HUB_REMOTE if remote is None else remote
    bind = HUB_BIND if bind is None else bind
    if not remote or bind in ("127.0.0.1", "localhost", ""):
        return ["127.0.0.1"]
    if bind == "0.0.0.0":
        return ["0.0.0.0"]
    return ["127.0.0.1", bind]

def tailscale_ip():
    """This device's Tailscale 100.x address if Tailscale is up (no packet is sent)."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("100.100.100.100", 53))   # Tailscale's MagicDNS address routes via the tailnet
        ip = s.getsockname()[0]
        s.close()
        return ip if ip.startswith("100.") else None
    except Exception:
        return None

class TelemetryCounters:
    """In-memory, since-start counters and last-seen times for GET /api/telemetry/summary (v8.12.0).
    Numbers only: nothing here holds message contents, keys or addresses. Reset on restart."""

    def __init__(self):
        self.lock = threading.Lock()
        self.counts = {}
        self.last = {}     # name -> unix seconds of the last occurrence

    def inc(self, name: str, n: int = 1, touch: bool = True):
        with self.lock:
            self.counts[name] = self.counts.get(name, 0) + n
            if touch:
                self.last[name] = time.time()

    def touch(self, name: str):
        with self.lock:
            self.last[name] = time.time()

    def snapshot(self) -> tuple:
        with self.lock:
            return dict(self.counts), dict(self.last)

TELEMETRY = TelemetryCounters()

class EngineState:
    def __init__(self):
        try:
            self.mesh_id = load_mesh_id()   # refuse to start on a bad value, never fall back silently
        except ValueError as e:
            sys.stderr.write(f"[x] FATAL: {e}\n")
            raise SystemExit(2)
        self.mesh_logged = set()  # (peer_ip, their_mesh) pairs already logged as rejected
        self.signing_key = load_or_create_key()          # same key every restart
        self.node_id = pubkey_hex(self.signing_key)       # node id = public key
        self.start_time = time.time()
        self.seen_event_ids = set()
        self.omnimind_telemetry = None   # latest OmniMind agent payload
        self.omnimind_received_at = 0.0
        self.active_peers = {}  # {peer_ip: {"ip": peer_ip, "port": 5005, "last_seen": time.time()}}
        self.rx_bytes = 0
        self.tx_bytes = 0
        self.lock = threading.Lock()
        # None = no allowlist (any valid signature accepted). Raises on a bad/missing file.
        self.file_trusted_keys = load_trusted_keys()
        self.trusted_keys = None
        if self.file_trusted_keys is not None:
            self.trusted_keys = set(self.file_trusted_keys) | {self.node_id}  # our own relayed events
        # v8.24.0 quiet mesh. Paired devices also join the allowlist when one is configured.
        try:
            self.quiet_mode = qm.parse_mode()
            self.beacon_extra_targets = qm.parse_targets()
        except ValueError as e:
            sys.stderr.write(f"[x] FATAL: {e}\n")
            raise SystemExit(2)
        self.paired = qm.PairedStore(paired_store_path(),
                                     restrict=lambda path, is_dir: restrict_to_owner(path, is_dir=is_dir))
        if self.trusted_keys is not None and self.quiet_mode != "off":
            self.trusted_keys |= self.paired.keys()
        self.pair_offer = None                 # qm.PairOffer while one is showing
        self.pair_open_seen = {}               # ip -> (p2p port, seen at): "pairing open" beacons heard
        self.p2p_gate = qm.IPGate(burst=_env_float("OMNI_P2P_RATE_BURST", 30.0),
                                  rate=_env_float("OMNI_P2P_RATE_PER_S", 5.0),
                                  fail_limit=int(_env_float("OMNI_P2P_FAIL_LIMIT", 5)),
                                  block_s=_env_float("OMNI_P2P_BLOCK_S", 600.0))
        self.handshakes = {}                   # sid -> half-done /p2p/auth (server side)
        self.sessions_srv = {}                 # sid -> authenticated peer session (server side)
        self.sessions_cli = {}                 # (host, port) -> our session at that peer (client side)
        self.cli_backoff = {}                  # (host, port) -> don't retry the handshake before
        self.auth_nonces = {}                  # client nonce -> seen at (replay guard for /p2p/auth)
        self.own_beacon_nonces = collections.deque(maxlen=512)
        self.beacon_nonces_seen = collections.OrderedDict()
        self.paired_live = {}                  # pubkey -> {"host", "port", "last_seen"} after a good handshake
        self.hub_token = load_or_create_hub_token() if HUB_REMOTE else None
        self.local_token = load_or_create_local_token() if LOCAL_TOKEN_REQUIRED else None
        try:
            self.sync_peers = parse_sync_peers()
        except ValueError as e:
            sys.stderr.write(f"[x] FATAL: {e}\n")
            raise SystemExit(2)
        self.catchup_lock = threading.Lock()   # one catch-up run at a time
        # v8.18.0: peers an app on this device found over a radio (BLE / Wi-Fi Aware / LAN scan) and
        # handed in on loopback POST /api/sync/peers. {(host, port): {"transport", "node_hash", "last_seen"}}
        self.radio_peers = {}
        # v8.21.0: nodes behind NAT that dialed us and proved mesh membership with a signed hello.
        # We can't dial them back, but they may pull (catch-up) and forward signals. {ip: {...}}
        self.inbound_peers = {}
        self.dialback_last = {}               # ip -> last dial-back time (rate limit)
        self.catchup_wake = threading.Event()  # set when a new peer shows up
        self.last_catchup = None               # summary of the last run, shown in node-health
        self.udp_listener = "starting"         # "listening" / "bind failed: ..." (telemetry summary)

STATE = EngineState()

def get_local_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"

LOCAL_IP = get_local_ip()

def init_db() -> Path:
    db_path = Path.cwd() / "continuity_events.db"
    conn = sqlite3.connect(str(db_path))
    c = conn.cursor()
    c.execute("PRAGMA journal_mode=WAL;")
    c.execute("""
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id TEXT UNIQUE NOT NULL,
            action TEXT NOT NULL,
            author_pubkey TEXT NOT NULL,
            previous_hash TEXT NOT NULL,
            timestamp REAL NOT NULL,
            payload_json TEXT DEFAULT '{}',
            signature TEXT
        );
    """)
    # Migration check for payload_json column
    c.execute("PRAGMA table_info(events);")
    columns = [col[1] for col in c.fetchall()]
    if "payload_json" not in columns:
        c.execute("ALTER TABLE events ADD COLUMN payload_json TEXT DEFAULT '{}';")
        conn.commit()
    if "signature" not in columns:
        c.execute("ALTER TABLE events ADD COLUMN signature TEXT;")
        conn.commit()
    if "ts_ms" not in columns:  # exact signed int-ms time; NULL for legacy float events
        c.execute("ALTER TABLE events ADD COLUMN ts_ms INTEGER;")
        conn.commit()

    # Load seen event_ids into memory for fast deduplication
    c.execute("SELECT event_id FROM events;")
    for row in c.fetchall():
        if row[0]:
            STATE.seen_event_ids.add(row[0])

    # Ensure Genesis event exists
    c.execute("SELECT COUNT(*) FROM events;")
    if c.fetchone()[0] == 0:
        genesis_time = 1700000000.0
        genesis_hash = "0x" + "0" * 64
        c.execute("""
            INSERT INTO events (event_id, action, author_pubkey, previous_hash, timestamp, payload_json)
            VALUES (?, ?, ?, ?, ?, ?)
        """, ("0xgenesis_000", "GENESIS_NODE_INIT", STATE.node_id, genesis_hash, genesis_time, json.dumps({"system": "Genesis Node Init"})))
        STATE.seen_event_ids.add("0xgenesis_000")
        conn.commit()
    conn.close()
    return db_path

def compute_canonical_event_id(action: str, author_pubkey: str, payload_obj: dict, previous_hash: str, timestamp: float = None, ts_ms: int = None) -> str:
    """Legacy events hash with float "timestamp"; new events hash with int-ms "ts" (see omni_signing)."""
    struct = {"action": action, "author_pubkey": author_pubkey, "payload": payload_obj,
              "previous_hash": previous_hash}
    if ts_ms is not None:
        struct["ts"] = ts_ms
    else:
        struct["timestamp"] = timestamp
    return "0x" + hashlib.sha256(canonical_event_bytes(struct)).hexdigest()

def resolve_event_time(data: dict, is_local: bool) -> tuple:
    """Returns (time_fields, timestamp_seconds_for_db, ts_ms_or_None). Raises ValueError on bad input.

    - "ts" present: must be an integer (ms). Kept as-is, it is part of the signed bytes.
    - "timestamp" present: legacy float seconds, kept as before.
    - neither: remote events are rejected; local events get a fresh int-ms ts
      (float seconds instead when OMNI_LEGACY_FLOAT_TS=1).
    """
    if "ts" in data and "timestamp" in data:
        raise ValueError("send exactly one of 'ts' (int ms) or 'timestamp' (float s)")
    if "ts" in data:
        ts = data["ts"]
        if not isinstance(ts, int) or isinstance(ts, bool) or ts < 0:
            raise ValueError("'ts' must be a non-negative integer number of milliseconds")
        return {"ts": ts}, ts / 1000.0, ts
    if "timestamp" in data:
        try:
            timestamp = float(data["timestamp"])
        except (ValueError, TypeError):
            if not is_local:
                raise ValueError("'timestamp' is not a number")
            timestamp = time.time()
        return {"timestamp": timestamp}, timestamp, None
    if not is_local:
        raise ValueError("peer event has no 'ts' or 'timestamp'")
    if LEGACY_FLOAT_TS:
        timestamp = time.time()
        return {"timestamp": timestamp}, timestamp, None
    ts = now_ms()
    return {"ts": ts}, ts / 1000.0, ts

def _chain_and_insert(c, data, action, author, payload_obj, time_fields, timestamp, ts_ms, origin_peer):
    """Runs inside process_and_store_event's write transaction. Returns (response, status); a stored
    event's response carries _event_id/_prev_hash/_signature for the caller to pop."""
    c.execute("SELECT event_id FROM events ORDER BY id DESC LIMIT 1;")
    last_row = c.fetchone()
    expected_prev_hash = last_row[0] if last_row else ("0x" + "0" * 64)

    provided_prev_hash = data.get("previous_hash")
    prev_hash = provided_prev_hash if provided_prev_hash else expected_prev_hash

    computed_event_id = compute_canonical_event_id(action, author, payload_obj, prev_hash, timestamp, ts_ms)
    provided_event_id = data.get("event_id")
    if provided_event_id and provided_event_id != computed_event_id:
        return {"status": "ERROR", "message": f"Event hash mismatch. Computed: {computed_event_id}, Provided: {provided_event_id}"}, 400
    event_id = computed_event_id

    # --- Ed25519: remote events must be signed by their author; local events get signed by us ---
    unsigned = {"action": action, "author_pubkey": author, "payload": payload_obj,
                "previous_hash": prev_hash, **time_fields}
    if origin_peer is None:
        signature = sign_event(STATE.signing_key, unsigned)
    else:
        signature = str(data.get("signature", ""))
        if not verify_event(dict(unsigned, signature=signature)):
            return {"status": "ERROR", "message": "Invalid or missing signature"}, 401
        if not is_trusted(author, STATE.trusted_keys):
            return {"status": "ERROR", "message": "Author key is not in this node's trusted-keys allowlist"}, 403

    with STATE.lock:
        if event_id in STATE.seen_event_ids:
            return {"status": "SUCCESS", "event_id": event_id, "result": "ALREADY_EXISTS"}, 200
    c.execute("SELECT id FROM events WHERE event_id = ?;", (event_id,))
    if c.fetchone():
        with STATE.lock:
            STATE.seen_event_ids.add(event_id)
        return {"status": "SUCCESS", "event_id": event_id, "result": "ALREADY_EXISTS"}, 200

    c.execute("""
        INSERT INTO events (event_id, action, author_pubkey, previous_hash, timestamp, payload_json, signature, ts_ms)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (event_id, action, author, prev_hash, timestamp, json.dumps(payload_obj), signature, ts_ms))
    return {"status": "SUCCESS", "_event_id": event_id, "_prev_hash": prev_hash, "_signature": signature}, 200

def process_and_store_event(data: dict, origin_peer: str = None, relay: bool = True) -> tuple[dict, int]:
    """Stores one event (see _process_and_store_event) and counts the outcome for the telemetry summary.
    Local events are signed by this node; peer/remote events had their author signature verified."""
    resp, status = _process_and_store_event(data, origin_peer, relay)
    src = "local" if origin_peer is None else "peer"
    if status == 200:
        TELEMETRY.inc("events_duplicate" if resp.get("result") == "ALREADY_EXISTS" else f"events_stored_{src}")
    elif status == 401:
        TELEMETRY.inc("events_rejected_signature")
    elif status == 403:
        TELEMETRY.inc("events_rejected_untrusted")
    else:
        TELEMETRY.inc("events_rejected_invalid")
    return resp, status

def _process_and_store_event(data: dict, origin_peer: str = None, relay: bool = True) -> tuple[dict, int]:
    action = str(data.get("action", "USER_ACTION")).strip()
    if origin_peer is None:
        author = STATE.node_id   # local app: this node is the author, never trust a client-supplied name
    else:
        author = str(data.get("author_pubkey", "")).strip()
    payload_obj = data.get("payload", {})
    if not isinstance(payload_obj, dict):
        payload_obj = {}

    # Time field: int-ms "ts" (new) or float "timestamp" (legacy); exactly what was signed
    try:
        time_fields, timestamp, ts_ms = resolve_event_time(data, is_local=origin_peer is None)
    except ValueError as e:
        return {"status": "ERROR", "message": str(e)}, 400

    # Replay of an already-stored event is a no-op (content-addressed event_id dedup below). Old events
    # are fine (catch-up needs them), but far-future ones are rejected so a peer can't pin the head.
    if timestamp > time.time() + MAX_FUTURE_SKEW_S:
        return {"status": "ERROR", "message": f"Event time is more than {int(MAX_FUTURE_SKEW_S)}s in the future"}, 400

    db_path = Path.cwd() / "continuity_events.db"
    # Read-head + insert is one critical section: without it two concurrent appends both chain onto
    # the same head and fork the log (issue #7). The thread lock covers this process; BEGIN IMMEDIATE
    # takes SQLite's write lock so a second process on the same DB can't interleave either.
    with DB_WRITE_LOCK:
        conn = sqlite3.connect(str(db_path), timeout=10.0, isolation_level=None)
        try:
            c = conn.cursor()
            c.execute("BEGIN IMMEDIATE;")
            result = _chain_and_insert(c, data, action, author, payload_obj, time_fields, timestamp,
                                       ts_ms, origin_peer)
            if result[1] == 200 and result[0].get("result") != "ALREADY_EXISTS":
                c.execute("COMMIT;")
            else:
                c.execute("ROLLBACK;")
        except Exception:
            try:
                conn.execute("ROLLBACK;")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()
    resp, status = result
    if status != 200 or resp.get("result") == "ALREADY_EXISTS":
        return resp, status
    event_id, prev_hash, signature = resp.pop("_event_id"), resp.pop("_prev_hash"), resp.pop("_signature")

    with STATE.lock:
        STATE.seen_event_ids.add(event_id)

    event_envelope = {
        "event_id": event_id,
        "action": action,
        "author_pubkey": author,
        "previous_hash": prev_hash,
        **time_fields,  # "ts" or "timestamp", never both: peers verify exactly what was signed
        "payload": payload_obj,
        "signature": signature
    }

    # Relay to active P2P peers (skipping origin sender). Catch-up passes relay=False: every peer
    # reconciles for itself, so re-relaying a backlog would only multiply traffic.
    if relay:
        threading.Thread(target=relay_event_to_peers, args=(event_envelope, origin_peer), daemon=True).start()

    return {"status": "SUCCESS", "event_id": event_id, "merkle_hash": prev_hash, **time_fields}, 200

# v8.18.1: peer traffic never goes through an HTTP proxy. urllib.urlopen honours HTTP(S)_PROXY and, on
# Windows, the system proxy from the registry; its NO_PROXY matching also misses bracketed IPv6 hosts,
# so a Wi-Fi Aware peer like [fe80::1%aware_data0] was sent to the proxy and got its 404 back.
_PEER_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

def relay_event_to_peers(event_envelope: dict, origin_peer: str = None):
    with STATE.lock:
        peers = list(STATE.active_peers.values())
    seen = {(p.get("ip"), int(p.get("port") or P2P_SYNC_PORT)) for p in peers}
    peers += [{"ip": h, "port": p} for h, p, _ in radio_peers_fresh() if (h, p) not in seen]
    seen |= {(p.get("ip"), int(p.get("port") or P2P_SYNC_PORT)) for p in peers}
    for h, p in paired_live_peers():        # v8.24.0: paired devices, reached through a signed session
        if (h, p) not in seen and not is_self_addr(h, p):
            peers.append({"ip": h, "port": p, "paired": True})

    json_bytes = json.dumps(event_envelope, sort_keys=True, separators=(',', ':')).encode('utf-8')
    for peer in peers:
        peer_ip = peer.get("ip")
        if not peer_ip or ((peer_ip == LOCAL_IP or peer_ip == "127.0.0.1") and not peer.get("paired")):
            continue
        peer_port = int(peer.get("port") or P2P_SYNC_PORT)   # the port the peer advertised
        if origin_peer and (peer_ip == origin_peer or f"{peer_ip}:{peer_port}" == origin_peer):
            continue  # Skip relaying back to sender!

        try:
            code, _ = peer_request(peer_ip, peer_port, "/p2p/sync", json_bytes, timeout=2.0)
            if code == 200:
                TELEMETRY.inc("relay_ok")
                for sha in asset_refs(event_envelope.get("payload")):
                    if not push_asset_to_peer(peer_ip, peer_port, sha):
                        TELEMETRY.inc("relay_asset_failed")
            else:
                TELEMETRY.inc("relay_failed")
        except Exception:
            TELEMETRY.inc("relay_failed")

BEACON_DOMAIN = b"OMNI_BEACON_V1\n"   # domain-separates beacon signatures from event signatures
BEACON_MAX_AGE_MS = 60_000
REQUIRE_SIGNED_BEACONS = os.environ.get("OMNI_REQUIRE_SIGNED_BEACONS", "").strip() in ("1", "true", "yes")

def _beacon_bytes(msg: dict) -> bytes:
    body = {k: v for k, v in msg.items() if k != "sig"}
    return BEACON_DOMAIN + json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")

def _log_beacon_reject_once(peer_ip: str, reason: str):
    key = (peer_ip, "beacon:" + reason)
    with STATE.lock:
        if key in STATE.mesh_logged:
            return
        if len(STATE.mesh_logged) >= 1024:
            STATE.mesh_logged.clear()
        STATE.mesh_logged.add(key)
    print(f"[!] UDP discovery: ignoring {peer_ip}: {reason}", flush=True)

def build_beacon() -> dict:
    """UDP 9101 beacon, signed with this node's Ed25519 key (node_id is the public key)."""
    msg = {"type": "OMNI_P2P_BEACON", "node_id": STATE.node_id, "mesh_id": STATE.mesh_id,
           "ip": LOCAL_IP, "port": P2P_SYNC_PORT, "transport": "UDP_LAN", "ts": now_ms()}
    enc = encounter_beacon_id()      # v8.29.0: only while encounters are on (random, rotating)
    if enc:
        msg["enc"] = enc
    msg["sig"] = STATE.signing_key.sign(_beacon_bytes(msg)).hex()
    return msg

def beacon_signature_ok(msg: dict) -> bool:
    """Signed beacon: valid Ed25519 sig by node_id over the beacon, and ts within 60 s of now
    (stops a captured beacon being replayed later)."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.exceptions import InvalidSignature
    ts = msg.get("ts")
    if not isinstance(ts, int) or isinstance(ts, bool) or abs(now_ms() - ts) > BEACON_MAX_AGE_MS:
        return False
    try:
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(str(msg.get("node_id", ""))))
        pub.verify(bytes.fromhex(str(msg.get("sig", ""))), _beacon_bytes(msg))
        return True
    except (ValueError, TypeError, InvalidSignature):
        return False

def beacon_allowed(msg: dict, peer_ip: str) -> bool:
    """Signed beacons must verify (and, with an allowlist, come from a trusted key). Unsigned beacons
    (pre-8.9 daemons) are accepted only when there is no allowlist and OMNI_REQUIRE_SIGNED_BEACONS is off."""
    if "sig" in msg:
        if not beacon_signature_ok(msg):
            _log_beacon_reject_once(peer_ip, "bad-or-stale-beacon-signature")
            return False
        if not is_trusted(str(msg.get("node_id", "")), STATE.trusted_keys):
            _log_beacon_reject_once(peer_ip, "untrusted-beacon-key")
            return False
        return True
    if REQUIRE_SIGNED_BEACONS or STATE.trusted_keys is not None:
        _log_beacon_reject_once(peer_ip, "unsigned-beacon")
        return False
    return True

_QUIET_TARGETS = {"at": 0.0, "value": []}

def quiet_beacon_targets() -> list:
    """(addr, udp port) to send quiet beacons to: the directed broadcast of every RFC1918 interface
    (re-read every 60 s, Wi-Fi changes), plus OMNI_QUIET_BEACON_TARGETS. Never 255.255.255.255, never
    Tailscale (100.64/10), link-local or loopback broadcasts."""
    now = time.time()
    if now - _QUIET_TARGETS["at"] > 60.0:
        try:
            _QUIET_TARGETS["value"] = [(b, UDP_DISCOVERY_PORT) for b in qm.private_broadcasts(default_ip=LOCAL_IP)]
        except Exception:
            _QUIET_TARGETS["value"] = []
        _QUIET_TARGETS["at"] = now
    return list(_QUIET_TARGETS["value"]) + list(STATE.beacon_extra_targets)

def build_quiet_beacons() -> list:
    """One 48-byte token per paired mesh key: nonce || HMAC(beacon key, epoch || nonce). Nothing else."""
    out = []
    for entry in STATE.paired.entries():
        pkt = qm.beacon_token(entry["mesh_key"])
        STATE.own_beacon_nonces.append(pkt[:qm.NONCE_LEN])
        out.append(pkt)
    return out

def pair_open_beacon() -> bytes:
    """While an offer shows: "a pairing offer is open here, on this port". No key, code or id."""
    return json.dumps({"type": "OMNI_PAIR_OPEN", "port": P2P_SYNC_PORT}, separators=(",", ":")).encode("utf-8")

def _send_all(sock, payload: bytes, targets: list, counter: str):
    for addr in targets:
        try:
            sock.sendto(payload, addr)
            TELEMETRY.inc(counter)
        except OSError:
            TELEMETRY.inc("beacons_send_failed")

def udp_discovery_broadcaster():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    while True:
        try:
            quiet = quiet_active()
            if quiet:
                targets = quiet_beacon_targets()
                for pkt in build_quiet_beacons():
                    _send_all(sock, pkt, targets, "quiet_beacons_sent")
            else:
                payload = json.dumps(build_beacon()).encode('utf-8')
                sock.sendto(payload, ('<broadcast>', UDP_DISCOVERY_PORT))
                TELEMETRY.inc("beacons_sent")
                if OPEN_BEACON_TARGETS:     # v8.29.0: OMNI_OPEN_BEACON_TARGETS (labs, tests, no-broadcast Wi-Fi)
                    _send_all(sock, payload, OPEN_BEACON_TARGETS, "beacons_sent_unicast")
            if pair_offer_active():
                targets = quiet_beacon_targets() if quiet else \
                    [('<broadcast>', UDP_DISCOVERY_PORT)] + list(STATE.beacon_extra_targets)
                _send_all(sock, pair_open_beacon(), targets, "pair_open_beacons_sent")
        except Exception:
            TELEMETRY.inc("beacons_send_failed")
        time.sleep(3.0)

def log_mesh_reject_once(peer_ip: str, their_mesh, where: str):
    key = (peer_ip, their_mesh)
    with STATE.lock:
        if key in STATE.mesh_logged:
            return
        if len(STATE.mesh_logged) >= 1024:  # bound memory if a LAN host sprays random mesh ids
            STATE.mesh_logged.clear()
        STATE.mesh_logged.add(key)
    shown = repr(their_mesh)[:40] if their_mesh is not None else "missing"
    print(f"[!] {where}: ignoring {peer_ip}: mesh {shown} != ours ({STATE.mesh_id})", flush=True)

def handle_discovery_packet(msg: dict, peer_ip: str) -> bool:
    """Adds the sender to active_peers if it is a beacon from another node on our mesh. Returns True if added.
    In quiet mode (v8.24.0) open beacons are ignored: only paired devices are peers."""
    if not isinstance(msg, dict) or msg.get("type") != "OMNI_P2P_BEACON" or msg.get("node_id") == STATE.node_id:
        return False
    if quiet_active():
        TELEMETRY.inc("beacons_ignored_quiet")
        return False
    their_mesh = msg.get("mesh_id")
    if their_mesh != STATE.mesh_id:
        with STATE.lock:
            STATE.active_peers.pop(peer_ip, None)  # a peer that moved to another mesh is dropped
        log_mesh_reject_once(peer_ip, their_mesh, "UDP discovery")
        TELEMETRY.inc("beacons_rejected_mesh")
        return False
    if not beacon_allowed(msg, peer_ip):
        TELEMETRY.inc("beacons_rejected_signature")
        return False
    TELEMETRY.inc("beacons_accepted")
    peer_port = int(msg.get("port", P2P_SYNC_PORT))
    with STATE.lock:
        old = STATE.active_peers.get(peer_ip)
        is_new = old is None or time.time() - old["last_seen"] >= 15.0   # new or back after a gap
        STATE.active_peers[peer_ip] = {"ip": peer_ip, "port": peer_port, "last_seen": time.time(),
                                       "node_id": str(msg.get("node_id", ""))[:64],
                                       "signed": "sig" in msg}
    if is_new:
        STATE.catchup_wake.set()   # (re)connected peer: reconcile with it soon
    try:
        encounter_on_beacon(msg, peer_ip, peer_port, is_new)   # v8.29.0, no-op while encounters are off
    except Exception:
        TELEMETRY.inc("encounter_beacon_errors")
    return True

def udp_discovery_listener():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    if not IS_WINDOWS:   # on Windows this would let a second daemon share 9101
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind(('0.0.0.0', UDP_DISCOVERY_PORT))
    except Exception as e:
        STATE.udp_listener = f"bind failed: {type(e).__name__}"
        return
    STATE.udp_listener = "listening"

    while True:
        try:
            data, addr = sock.recvfrom(2048)
            if len(data) == qm.BEACON_LEN and data[:1] != b"{":
                handle_quiet_beacon(data, addr[0])
                continue
            msg = json.loads(data.decode('utf-8'))
            if isinstance(msg, dict) and msg.get("type") == "OMNI_PAIR_OPEN":
                note_pair_open(msg, addr[0])
                continue
            handle_discovery_packet(msg, addr[0])
        except Exception:
            pass

# --- Event feed (GET :5000/api/events/feed) -------------------------------------------------------
FEED_DEFAULT_LIMIT = 50
FEED_MAX_LIMIT = 200
_FEED_TYPE_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
_FEED_ARGS = {"limit", "before", "since", "type"}

def _feed_int(params: dict, name: str):
    vals = params.get(name)
    if not vals:
        return None
    v = vals[-1].strip()
    if not re.fullmatch(r"\d{1,18}", v):
        raise ValueError(f"'{name}' must be a non-negative integer")
    return int(v)

def parse_feed_query(query: str) -> dict:
    """Parses ?limit=&before=&since=&type= . Raises ValueError on bad input.
    limit: default 50, clamped to 1..200. before/since: event row ids (the cursor). type: action name."""
    params = urllib.parse.parse_qs(query or "", keep_blank_values=True)
    unknown = set(params) - _FEED_ARGS
    if unknown:
        raise ValueError(f"unknown parameter(s): {', '.join(sorted(unknown))}")
    limit = _feed_int(params, "limit")
    limit = FEED_DEFAULT_LIMIT if limit is None else max(1, min(limit, FEED_MAX_LIMIT))
    before = _feed_int(params, "before")
    since = _feed_int(params, "since")
    etype = None
    if params.get("type"):
        etype = params["type"][-1].strip()
        if etype and not _FEED_TYPE_RE.fullmatch(etype):
            raise ValueError("'type' must be 1-64 chars of A-Z a-z 0-9 _ . : -")
        etype = etype or None
    return {"limit": limit, "before": before, "since": since, "type": etype}

def _row_to_feed_event(row) -> dict:
    rowid, event_id, action, author, prev_hash, timestamp, payload_json, signature, ts_ms = row
    try:
        payload = json.loads(payload_json or "{}")
        if not isinstance(payload, dict):
            payload = {}
    except ValueError:
        payload = {}
    # Exactly the time field that was signed: int-ms "ts" for new events, float "timestamp" for legacy.
    time_fields = {"ts": int(ts_ms)} if ts_ms is not None else {"timestamp": timestamp}
    verified = False
    if signature:
        try:
            verified = bool(verify_event({"action": action, "author_pubkey": author, "payload": payload,
                                          "previous_hash": prev_hash, **time_fields, "signature": signature}))
        except Exception:
            verified = False
    return {
        "id": rowid,
        "event_id": event_id,
        "type": action,
        "action": action,
        "author_pubkey": author,
        "origin": "local" if author == STATE.node_id else "remote",
        **time_fields,
        "ts_ms": int(ts_ms) if ts_ms is not None else int(round(float(timestamp) * 1000)),
        "payload": payload,           # includes app_* fields (the app's own signed envelope) when present
        "previous_hash": prev_hash,
        "signature": signature,
        "verified": verified,         # node/author Ed25519 signature re-checked at read time
    }

def list_feed_events(limit: int = FEED_DEFAULT_LIMIT, before: int = None, since: int = None,
                     etype: str = None, db_path: Path = None) -> dict:
    """Newest-first page of stored events (local and those received via /p2p/sync).
    Ordered by row id (arrival order on this node), so the cursor is stable while new events arrive.
    Next page: ?before=<next_before>. Poll for new events: ?since=<latest_id>."""
    limit = max(1, min(int(limit), FEED_MAX_LIMIT))
    db_path = db_path or (Path.cwd() / "continuity_events.db")
    base = {"status": "OK", "node_id": STATE.node_id, "mesh_id": STATE.mesh_id, "version": VERSION,
            "limit": limit, "events": [], "count": 0, "has_more": False, "next_before": None, "latest_id": 0}
    if not db_path.exists():
        return base
    where, args = [], []
    if before is not None:
        where.append("id < ?"); args.append(before)
    if since is not None:
        where.append("id > ?"); args.append(since)
    if etype:
        where.append("action = ?"); args.append(etype)
    sql = ("SELECT id, event_id, action, author_pubkey, previous_hash, timestamp, payload_json, signature, ts_ms "
           "FROM events" + (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY id DESC LIMIT ?")
    conn = sqlite3.connect(str(db_path))
    try:
        c = conn.cursor()
        c.execute(sql, (*args, limit + 1))
        rows = c.fetchall()
        c.execute("SELECT COALESCE(MAX(id), 0) FROM events;")
        latest_id = c.fetchone()[0]
    finally:
        conn.close()
    has_more = len(rows) > limit
    rows = rows[:limit]
    events = [_row_to_feed_event(r) for r in rows]
    base.update(events=events, count=len(events), has_more=has_more, latest_id=latest_id,
                next_before=(events[-1]["id"] if has_more and events else None))
    return base

# --- Bug reports (v8.9.0): POST /api/bugs/report, GET /api/bugs/list -----------------------------
BUG_REPORT_ACTION = "bug_report"
BUG_REPORT_MAX_BYTES = 8 * 1024
BUG_REPORT_SCHEMA = 1
# field -> max length (characters). Only these keys are accepted; "what_happened" is required.
BUG_REPORT_FIELDS = {"what_happened": 4000, "title": 200, "app": 64, "app_version": 32, "device": 120,
                     "android_version": 32, "network": 64, "steps": 4000, "expected": 2000}
BUG_REPORT_REQUIRED = ("what_happened",)
_BUG_LIST_ARGS = {"limit"}

def validate_bug_report(data) -> dict:
    """The stored payload for a bug report body, or ValueError. Strings only, trimmed, length-capped;
    unknown keys are rejected so nothing unexpected (tokens, seeds, message contents) is stored."""
    if not isinstance(data, dict):
        raise ValueError("body must be a JSON object")
    unknown = set(data) - set(BUG_REPORT_FIELDS)
    if unknown:
        raise ValueError(f"unknown field(s): {', '.join(sorted(unknown))}")
    clean = {}
    for key, max_len in BUG_REPORT_FIELDS.items():
        if key not in data or data[key] is None:
            continue
        val = data[key]
        if not isinstance(val, str):
            raise ValueError(f"'{key}' must be a string")
        val = "".join(ch for ch in val if ch in "\n\t" or ch >= " ").strip()
        if len(val) > max_len:
            raise ValueError(f"'{key}' is longer than {max_len} characters")
        if val:
            clean[key] = val
    for key in BUG_REPORT_REQUIRED:
        if not clean.get(key):
            raise ValueError(f"'{key}' is required")
    return clean

def store_bug_report(data, via: str = "loopback") -> tuple:
    """Validates and appends a bug report as a normal node-signed chain event (the same
    process_and_store_event path as a local /api/events/append). Not relayed to peers on arrival."""
    try:
        payload = validate_bug_report(data)
    except ValueError as e:
        return {"status": "ERROR", "message": str(e)}, 400
    payload["schema"] = BUG_REPORT_SCHEMA
    payload["received_via"] = via
    resp, status = process_and_store_event({"action": BUG_REPORT_ACTION, "payload": payload},
                                           origin_peer=None, relay=False)
    if status == 200:
        resp = {"status": "SUCCESS", "event_id": resp.get("event_id"),
                **({"result": resp["result"]} if resp.get("result") else {})}
    return resp, status

def parse_bug_list_query(query: str) -> int:
    params = urllib.parse.parse_qs(query or "", keep_blank_values=True)
    unknown = set(params) - _BUG_LIST_ARGS
    if unknown:
        raise ValueError(f"unknown parameter(s): {', '.join(sorted(unknown))}")
    limit = _feed_int(params, "limit")
    return FEED_DEFAULT_LIMIT if limit is None else max(1, min(limit, FEED_MAX_LIMIT))

def list_bug_reports(limit: int = FEED_DEFAULT_LIMIT, db_path: Path = None) -> dict:
    page = list_feed_events(limit, etype=BUG_REPORT_ACTION, db_path=db_path)
    reports = [{"id": e["id"], "event_id": e["event_id"], "ts_ms": e["ts_ms"], "verified": e["verified"],
                "author_pubkey": e["author_pubkey"], "report": e["payload"]} for e in page["events"]]
    return {"status": "OK", "node_id": page["node_id"], "version": VERSION, "limit": page["limit"],
            "count": len(reports), "has_more": page["has_more"], "reports": reports}

# --- User-signed app events (v8.13.0): the phone's key is the author, the hub only verifies -----------
# Profiles (and, from v8.14.0, comments/reactions) are events signed by the PERSON's Ed25519 key
# (StargateIdentity on the phone), stored exactly as signed with author_pubkey = that key, and relayed /
# caught up like any peer event. The hub never signs on a person's behalf. Envelope = the same canonical
# event the app already signs for posts: {"action","author_pubkey","previous_hash","ts","payload",
# "signature"[,"event_id"]} (see Admin/docs/SIGNED_EVENTS.md). previous_hash is the author's own chain
# head (the hub doesn't enforce per-author continuity). See Admin/docs/PROFILES_AND_CONTACTS.md.
USER_EVENT_MAX_BYTES = 16 * 1024
USER_EVENT_FIELDS = {"event_id", "action", "author_pubkey", "previous_hash", "ts", "payload", "signature"}
_HEX_HASH_RE = re.compile(r"0x[0-9a-f]{64}")
_USER_SIG_RE = re.compile(r"[0-9a-f]{128}")
USER_RATE_WINDOW_S = 60.0
try:
    USER_RATE_MAX = max(1, int(os.environ.get("OMNI_USER_RATE_MAX", "30")))   # writes per author per minute
except ValueError:
    USER_RATE_MAX = 30
RESERVED_USER_ACTIONS = {}   # action -> endpoint; /api/events/append refuses these (filled below)


class SlidingWindowLimiter:
    """Per-key sliding-window rate limit (spec Module 1.2 tier 3: max publication rate per pubkey)."""

    def __init__(self, max_events: int, window_s: float, clock=time.monotonic):
        self.max, self.window, self.clock = max_events, window_s, clock
        self.hits = {}
        self.lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = self.clock()
        with self.lock:
            q = [t for t in self.hits.get(key, []) if now - t < self.window]
            if len(q) >= self.max:
                self.hits[key] = q
                return False
            q.append(now)
            self.hits[key] = q
            if len(self.hits) > 20_000:
                self.hits = {k: v for k, v in self.hits.items() if v and now - v[-1] < self.window}
            return True


USER_RATE = SlidingWindowLimiter(USER_RATE_MAX, USER_RATE_WINDOW_S)


def parse_user_event(data, validators: dict) -> dict:
    """The phone-signed event in a request body, schema-checked (not yet signature-checked).
    validators: action -> fn(payload) returning the payload or raising ValueError."""
    if not isinstance(data, dict):
        raise ValueError("body must be a JSON object (a signed event envelope)")
    unknown = set(data) - USER_EVENT_FIELDS
    if unknown:
        raise ValueError(f"unknown field(s): {', '.join(sorted(unknown))}")
    action = data.get("action")
    if action not in validators:
        raise ValueError(f"'action' must be one of: {', '.join(sorted(validators))}")
    author = data.get("author_pubkey")
    if not isinstance(author, str) or not _PUBKEY_RE.fullmatch(author):
        raise ValueError("'author_pubkey' must be a 64-char lowercase hex Ed25519 public key")
    ts = data.get("ts")
    if not isinstance(ts, int) or isinstance(ts, bool) or ts < 0:
        raise ValueError("'ts' must be an integer (milliseconds since epoch)")
    prev = data.get("previous_hash")
    if not isinstance(prev, str) or not _HEX_HASH_RE.fullmatch(prev):
        raise ValueError("'previous_hash' must be 0x + 64 hex (the author's previous event id, or 0x00..00)")
    sig = data.get("signature")
    if not isinstance(sig, str) or not _USER_SIG_RE.fullmatch(sig):
        raise ValueError("'signature' must be a 128-char lowercase hex Ed25519 signature")
    if "event_id" in data and (not isinstance(data["event_id"], str) or not _HEX_HASH_RE.fullmatch(data["event_id"])):
        raise ValueError("'event_id' must be 0x + 64 hex")
    payload = validators[action](data.get("payload"))
    ev = {"action": action, "author_pubkey": author, "previous_hash": prev, "ts": ts,
          "payload": payload, "signature": sig}
    if "event_id" in data:
        ev["event_id"] = data["event_id"]
    return ev


def user_event_signature_ok(ev: dict) -> bool:
    try:
        return bool(verify_event({k: ev[k] for k in ("action", "author_pubkey", "previous_hash", "ts",
                                                     "payload", "signature")}))
    except Exception:
        return False


def store_user_event(data, validators: dict, via: str = "loopback") -> tuple:
    """Validate -> verify the author's signature -> per-author rate limit -> store as signed (relayed to
    peers like any peer event). Replays of a stored event answer ALREADY_EXISTS."""
    try:
        ev = parse_user_event(data, validators)
    except ValueError as e:
        return {"status": "ERROR", "message": str(e)}, 400
    if not user_event_signature_ok(ev):
        TELEMETRY.inc("user_events_rejected_signature")
        return {"status": "ERROR", "message": "bad signature: must be the author's Ed25519 signature over the "
                                              "canonical event (action, author_pubkey, payload, previous_hash, ts)"}, 401
    if not USER_RATE.allow(ev["author_pubkey"]):
        TELEMETRY.inc("user_events_rate_limited")
        return {"status": "ERROR", "message": f"rate limited: max {USER_RATE_MAX} writes per minute per key"}, 429
    resp, status = process_and_store_event(ev, origin_peer=f"app-{via}")
    if status == 200:
        TELEMETRY.inc(f"user_events_{ev['action']}")
        resp = dict(resp, author_pubkey=ev["author_pubkey"], action=ev["action"])
    return resp, status


def _query_args(query: str, allowed: set) -> dict:
    params = urllib.parse.parse_qs(query or "", keep_blank_values=True)
    unknown = set(params) - allowed
    if unknown:
        raise ValueError(f"unknown parameter(s): {', '.join(sorted(unknown))}")
    return params


def _user_rows(actions, where: str = "", args: tuple = (), db_path: Path = None) -> list:
    """Stored events of the given actions as dicts, oldest row first, each re-verified: the signature must
    check out and the author must not be this node (user events are signed by people, never the hub)."""
    db_path = db_path or _db_path()
    if not db_path.exists():
        return []
    marks = ",".join("?" for _ in actions)
    sql = ("SELECT id, event_id, action, author_pubkey, previous_hash, timestamp, payload_json, signature, ts_ms "
           f"FROM events WHERE action IN ({marks})" + (f" AND {where}" if where else "") + " ORDER BY id ASC")
    conn = sqlite3.connect(str(db_path))
    try:
        rows = conn.execute(sql, (*actions, *args)).fetchall()
    finally:
        conn.close()
    out = []
    for r in rows:
        e = _row_to_feed_event(r)
        if e["verified"] and "ts" in e and e["author_pubkey"] != STATE.node_id:
            out.append(e)
    return out


# --- Profiles: handle + display name signed by the person's key ------------------------------------
PROFILE_ACTION = "profile_update"
PROFILE_SCHEMA = 1
_HANDLE_RE = re.compile(r"[a-z0-9_]{3,20}")
PROFILE_TEXT_FIELDS = {"display_name": 48, "bio": 280, "avatar": 200}
_PROFILE_LIST_ARGS = {"limit", "q"}


def _clean_text(value, name: str, max_len: int, multiline: bool = False) -> str:
    if not isinstance(value, str):
        raise ValueError(f"'{name}' must be a string")
    v = "".join(ch for ch in value if ch >= " " or (multiline and ch == "\n")).strip()
    if len(v) > max_len:
        raise ValueError(f"'{name}' is longer than {max_len} characters")
    return v


def validate_profile(p) -> dict:
    if not isinstance(p, dict):
        raise ValueError("payload must be an object")
    unknown = set(p) - {"schema", "handle", "omnicast"} - set(PROFILE_TEXT_FIELDS)
    if unknown:
        raise ValueError(f"unknown profile field(s): {', '.join(sorted(unknown))}")
    if p.get("schema") != PROFILE_SCHEMA:
        raise ValueError(f"'schema' must be {PROFILE_SCHEMA}")
    if not isinstance(p.get("handle"), str) or not _HANDLE_RE.fullmatch(p["handle"]):
        raise ValueError("'handle' must be 3-20 chars of a-z 0-9 _")
    for k, n in PROFILE_TEXT_FIELDS.items():
        if k in p and _clean_text(p[k], k, n, multiline=(k == "bio")) != p[k]:
            raise ValueError(f"'{k}' has control characters or surrounding spaces; send it trimmed")
    if "omnicast" in p and not isinstance(p["omnicast"], bool):
        raise ValueError("'omnicast' must be true or false (accepts OmniCast calls)")
    return p


def handle_display(handle: str, pubkey: str) -> str:
    """@handle.abcd: the 4-hex key suffix tells two people with the same handle apart. Handles are NOT
    unique (there is no global registry); the pubkey is the identity."""
    return f"@{handle}.{pubkey[:4]}"


def _profile_view(e: dict) -> dict:
    p = e["payload"]
    return {"pubkey": e["author_pubkey"], "handle": p["handle"], "handle_display": handle_display(p["handle"], e["author_pubkey"]),
            **{k: p[k] for k in ("display_name", "bio", "avatar", "omnicast") if k in p},
            "updated_ts_ms": e["ts"], "event_id": e["event_id"], "origin": e["origin"], "verified": True}


def latest_profiles(pubkey: str = None, db_path: Path = None) -> dict:
    """pubkey -> latest valid profile event (highest signed ts; ties by arrival)."""
    rows = _user_rows((PROFILE_ACTION,), "author_pubkey = ?" if pubkey else "", (pubkey,) if pubkey else (),
                      db_path)
    best = {}
    for e in rows:
        try:
            validate_profile(e["payload"])
        except ValueError:
            continue   # a peer can relay anything; invalid ones are ignored on read
        cur = best.get(e["author_pubkey"])
        if cur is None or e["ts"] >= cur["ts"]:
            best[e["author_pubkey"]] = e
    return best


def get_profile(query: str) -> tuple:
    try:
        params = _query_args(query, {"pubkey"})
        pk = credit_account((params.get("pubkey") or [""])[-1], allow_treasury=False)
    except ValueError as e:
        return {"status": "ERROR", "message": str(e)}, 400
    e = latest_profiles(pk).get(pk)
    if e is None:
        return {"status": "ERROR", "message": "no profile for that key on this hub", "pubkey": pk}, 404
    return {"status": "OK", "profile": _profile_view(e)}, 200


def list_profiles(query: str) -> tuple:
    try:
        params = _query_args(query, _PROFILE_LIST_ARGS)
        limit = _feed_int(params, "limit")
        q = (params.get("q") or [""])[-1].strip().lower().lstrip("@")
    except ValueError as e:
        return {"status": "ERROR", "message": str(e)}, 400
    limit = FEED_DEFAULT_LIMIT if limit is None else max(1, min(limit, FEED_MAX_LIMIT))
    views = [_profile_view(e) for e in latest_profiles().values()]
    if q:
        views = [v for v in views if v["handle"].startswith(q) or v["pubkey"].startswith(q)
                 or v.get("display_name", "").lower().startswith(q)]
    views.sort(key=lambda v: v["updated_ts_ms"], reverse=True)
    return {"status": "OK", "count": min(len(views), limit), "has_more": len(views) > limit,
            "profiles": views[:limit]}, 200


RESERVED_USER_ACTIONS[PROFILE_ACTION] = "/api/profile/update"

# --- Contact cards (QR), hub card, invite codes ---------------------------------------------------
# A contact card is a small JSON object the PERSON signs (domain-separated by "type"); a QR code holds
# "omni://contact?c=<base64url(card JSON)>". Contact lists themselves stay on the phone: the hub stores
# no social graph. Invite codes map a short code to a card for up to 7 days (SQLite side table, not the
# event log, not relayed).
CONTACT_CARD_TYPE = "omni.contact-card.v1"
HUB_CARD_TYPE = "omni.hub-card.v1"
CONTACT_CARD_FIELDS = {"type", "pubkey", "handle", "display_name", "hub", "ts", "sig"}
CONTACT_CARD_MAX_AGE_MS = 365 * 86_400_000
INVITE_TTL_DEFAULT_S = 24 * 3600
INVITE_TTL_MAX_S = 7 * 24 * 3600
INVITE_MAX_USES = 100
INVITE_ALPHABET = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"   # no 0/O/1/I/L
INVITE_CREATE_SKEW_MS = 600_000
_INVITE_CODE_RE = re.compile(r"[2-9A-HJKMNP-Z]{4}-?[2-9A-HJKMNP-Z]{4}")
INVITE_REDEEM_FAILS = SlidingWindowLimiter(20, 60.0)   # failed redeems per client per minute
INVITES_LOCK = threading.Lock()


def card_signing_bytes(card: dict) -> bytes:
    """Sorted-key compact JSON of every field except "sig", raw UTF-8 (same rule as OmniCast signaling)."""
    return json.dumps({k: v for k, v in card.items() if k != "sig"}, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def _b64url_json(obj: dict) -> str:
    import base64
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def decode_qr_payload(text: str, kind: str) -> dict:
    """'omni://<kind>?c=<base64url JSON>' -> the JSON object. Raises ValueError."""
    import base64
    prefix = f"omni://{kind}?c="
    if not isinstance(text, str) or not text.startswith(prefix) or len(text) > 4096:
        raise ValueError(f"QR text must start with {prefix}")
    b = text[len(prefix):]
    try:
        obj = json.loads(base64.urlsafe_b64decode(b + "=" * (-len(b) % 4)).decode("utf-8"))
    except Exception:
        raise ValueError("QR payload is not base64url JSON")
    if not isinstance(obj, dict):
        raise ValueError("QR payload is not a JSON object")
    return obj


def verify_contact_card(card, now: int = None) -> dict:
    """The card if it is well-formed and signed by its own pubkey, else ValueError."""
    now = now_ms() if now is None else now
    if not isinstance(card, dict):
        raise ValueError("card must be a JSON object")
    unknown = set(card) - CONTACT_CARD_FIELDS
    if unknown:
        raise ValueError(f"unknown card field(s): {', '.join(sorted(unknown))}")
    if card.get("type") != CONTACT_CARD_TYPE:
        raise ValueError(f"'type' must be {CONTACT_CARD_TYPE}")
    pk = card.get("pubkey")
    if not isinstance(pk, str) or not _PUBKEY_RE.fullmatch(pk):
        raise ValueError("'pubkey' must be a 64-char lowercase hex Ed25519 public key")
    if not isinstance(card.get("handle"), str) or not _HANDLE_RE.fullmatch(card["handle"]):
        raise ValueError("'handle' must be 3-20 chars of a-z 0-9 _")
    if "display_name" in card:
        _clean_text(card["display_name"], "display_name", 48)
    if "hub" in card:
        hub = card["hub"]
        if (not isinstance(hub, dict) or set(hub) - {"host", "ipc_port"} or not isinstance(hub.get("host"), str)
                or not _PEER_HOST_RE.fullmatch(hub["host"])
                or not isinstance(hub.get("ipc_port", 5000), int) or not 0 < hub.get("ipc_port", 5000) < 65536):
            raise ValueError("'hub' must be {\"host\": <ip or name>, \"ipc_port\"?: <1-65535>}")
    ts = card.get("ts")
    if not isinstance(ts, int) or isinstance(ts, bool) or ts < 0:
        raise ValueError("'ts' must be an integer (milliseconds since epoch)")
    if ts > now + MAX_FUTURE_SKEW_S * 1000:
        raise ValueError("card 'ts' is in the future")
    if now - ts > CONTACT_CARD_MAX_AGE_MS:
        raise ValueError("card is older than a year; ask for a fresh one")
    sig = card.get("sig")
    if not isinstance(sig, str) or not _USER_SIG_RE.fullmatch(sig):
        raise ValueError("'sig' must be a 128-char lowercase hex Ed25519 signature")
    if not _ed25519_ok(pk, sig, card_signing_bytes(card)):
        raise ValueError("bad signature: the card must be signed by its own pubkey")
    return card


def contacts_verify(data) -> tuple:
    """Body: a contact card, or {"qr": "omni://contact?c=..."}."""
    try:
        if isinstance(data, dict) and set(data) == {"qr"}:
            data = decode_qr_payload(data["qr"], "contact")
        card = verify_contact_card(data)
    except ValueError as e:
        return {"status": "ERROR", "valid": False, "message": str(e)}, 400
    prof = latest_profiles(card["pubkey"]).get(card["pubkey"])
    return {"status": "OK", "valid": True, "card": card,
            "handle_display": handle_display(card["handle"], card["pubkey"]),
            "qr": "omni://contact?c=" + _b64url_json(card),
            "profile": _profile_view(prof) if prof else None}, 200


def hub_card() -> dict:
    """Node-signed card for a "join this hub" QR. Never carries the bearer token."""
    addrs = [h for h in hub_listen_hosts() if h not in ("0.0.0.0", "::")]
    ts_ip = tailscale_ip()
    if ts_ip and ts_ip not in addrs:
        addrs.append(ts_ip)
    card = {"type": HUB_CARD_TYPE, "node_id": STATE.node_id, "mesh_id": STATE.mesh_id, "version": VERSION,
            "ipc_port": CONTINUITY_IPC_PORT, "telemetry_port": TELEMETRY_PORT, "addresses": addrs,
            "remote_hub": bool(HUB_REMOTE), "ts": now_ms()}
    card["sig"] = STATE.signing_key.sign(card_signing_bytes(card)).hex()
    return {"status": "OK", "card": card, "qr": "omni://hub?c=" + _b64url_json(card),
            "note": "the bearer token is not in the card; copy ~/.omni/hub_token separately"}


def _invites_db():
    conn = sqlite3.connect(str(_db_path()), timeout=10.0)
    conn.execute("CREATE TABLE IF NOT EXISTS invites (code TEXT PRIMARY KEY, card_json TEXT NOT NULL, "
                 "pubkey TEXT NOT NULL, created_ms INTEGER NOT NULL, expires_ms INTEGER NOT NULL, "
                 "max_uses INTEGER NOT NULL, uses INTEGER NOT NULL DEFAULT 0)")
    return conn


def _norm_code(code) -> str:
    if not isinstance(code, str) or not _INVITE_CODE_RE.fullmatch(code.strip().upper()):
        raise ValueError("invite code must look like ABCD-EFGH")
    c = code.strip().upper().replace("-", "")
    return f"{c[:4]}-{c[4:]}"


def invites_create(data) -> tuple:
    """Body: {"card": <contact card, ts within 10 min>, "ttl_s"?: <=604800, "max_uses"?: 1-100}."""
    try:
        if not isinstance(data, dict) or set(data) - {"card", "ttl_s", "max_uses"}:
            raise ValueError("body must be {\"card\", \"ttl_s\"?, \"max_uses\"?}")
        now = now_ms()
        card = verify_contact_card(data.get("card"), now)
        if abs(now - card["ts"]) > INVITE_CREATE_SKEW_MS:
            raise ValueError("card 'ts' must be within 10 minutes of the hub clock (sign a fresh card)")
        ttl = data.get("ttl_s", INVITE_TTL_DEFAULT_S)
        uses = data.get("max_uses", 1)
        if not isinstance(ttl, int) or isinstance(ttl, bool) or not 60 <= ttl <= INVITE_TTL_MAX_S:
            raise ValueError(f"'ttl_s' must be 60-{INVITE_TTL_MAX_S}")
        if not isinstance(uses, int) or isinstance(uses, bool) or not 1 <= uses <= INVITE_MAX_USES:
            raise ValueError(f"'max_uses' must be 1-{INVITE_MAX_USES}")
    except ValueError as e:
        return {"status": "ERROR", "message": str(e)}, 400
    if not USER_RATE.allow("invite:" + card["pubkey"]):
        return {"status": "ERROR", "message": "rate limited: too many invites from this key"}, 429
    with INVITES_LOCK:
        conn = _invites_db()
        try:
            conn.execute("DELETE FROM invites WHERE expires_ms < ? OR uses >= max_uses", (now,))
            if conn.execute("SELECT COUNT(*) FROM invites WHERE pubkey = ?", (card["pubkey"],)).fetchone()[0] >= 20:
                return {"status": "ERROR", "message": "this key already has 20 live invites"}, 429
            for _ in range(10):
                raw = "".join(secrets.choice(INVITE_ALPHABET) for _ in range(8))
                code = f"{raw[:4]}-{raw[4:]}"
                try:
                    conn.execute("INSERT INTO invites (code, card_json, pubkey, created_ms, expires_ms, max_uses) "
                                 "VALUES (?, ?, ?, ?, ?, ?)", (code, json.dumps(card), card["pubkey"], now,
                                                               now + ttl * 1000, uses))
                    conn.commit()
                    break
                except sqlite3.IntegrityError:
                    continue
            else:
                return {"status": "ERROR", "message": "could not allocate a code"}, 503
        finally:
            conn.close()
    TELEMETRY.inc("invites_created")
    return {"status": "OK", "code": code, "expires_ms": now + ttl * 1000, "max_uses": uses,
            "qr": f"omni://invite?code={code}"}, 200


def invites_redeem(query: str, client: str = "loopback") -> tuple:
    try:
        params = _query_args(query, {"code"})
        code = _norm_code((params.get("code") or [""])[-1])
    except ValueError as e:
        return {"status": "ERROR", "message": str(e)}, 400
    now = now_ms()
    with INVITES_LOCK:
        conn = _invites_db()
        try:
            row = conn.execute("SELECT card_json, expires_ms, max_uses, uses FROM invites WHERE code = ?",
                               (code,)).fetchone()
            if row and row[1] >= now and row[3] < row[2]:
                conn.execute("UPDATE invites SET uses = uses + 1 WHERE code = ?", (code,))
                conn.commit()
        finally:
            conn.close()
    if not row or row[1] < now or row[3] >= row[2]:
        if not INVITE_REDEEM_FAILS.allow(client):
            return {"status": "ERROR", "message": "too many failed invite codes; wait a minute"}, 429
        TELEMETRY.inc("invites_redeem_failed")
        return {"status": "ERROR", "message": "unknown, expired or used-up invite code"}, 404
    card = json.loads(row[0])
    TELEMETRY.inc("invites_redeemed")
    return {"status": "OK", "card": card, "handle_display": handle_display(card["handle"], card["pubkey"]),
            "uses_left": row[2] - row[3] - 1, "expires_ms": row[1]}, 200

# --- KickBack comments + reactions (v8.14.0): person-signed, keyed to a post id --------------------
# Spec: "every post, comment, and reaction" is signed (launch notes) and the feed has reaction overlays
# (spec Module 2). Both are person-signed events (same pattern as profiles). A post_id is the id the app
# shows for a post: its app_event_id (the phone-signed id, HubFeedEvent.dedupeKey) or, for a post with no
# app envelope, the node event id. The post does not have to be on this hub yet (it may arrive later by
# sync); answers say whether it is. See Admin/docs/SOCIAL.md.
COMMENT_ACTION = "kickback_comment"
REACTION_ACTION = "kickback_reaction"
POST_ACTION = "KICKBACK_POST"
SOCIAL_SCHEMA = 1
COMMENT_MAX_CHARS = 2000
REACTION_MAX_CHARS = 16
SOCIAL_COUNTS_MAX_IDS = 100


def _event_id_field(v, name: str) -> str:
    if not isinstance(v, str) or not _HEX_HASH_RE.fullmatch(v):
        raise ValueError(f"'{name}' must be 0x + 64 lowercase hex (an event id)")
    return v


def validate_comment(p) -> dict:
    if not isinstance(p, dict):
        raise ValueError("payload must be an object")
    unknown = set(p) - {"schema", "post_id", "text", "reply_to"}
    if unknown:
        raise ValueError(f"unknown comment field(s): {', '.join(sorted(unknown))}")
    if p.get("schema") != SOCIAL_SCHEMA:
        raise ValueError(f"'schema' must be {SOCIAL_SCHEMA}")
    _event_id_field(p.get("post_id"), "post_id")
    if "reply_to" in p:
        _event_id_field(p["reply_to"], "reply_to")
    text = p.get("text")
    if not isinstance(text, str) or not text.strip():
        raise ValueError("'text' must be a non-empty string")
    if _clean_text(text, "text", COMMENT_MAX_CHARS, multiline=True) != text:
        raise ValueError("'text' has control characters or surrounding spaces; send it trimmed")
    return p


def validate_reaction(p) -> dict:
    if not isinstance(p, dict):
        raise ValueError("payload must be an object")
    if set(p) != {"schema", "post_id", "reaction", "on"}:
        raise ValueError("reaction payload fields are exactly schema, post_id, reaction, on")
    if p["schema"] != SOCIAL_SCHEMA:
        raise ValueError(f"'schema' must be {SOCIAL_SCHEMA}")
    _event_id_field(p["post_id"], "post_id")
    r = p["reaction"]
    if (not isinstance(r, str) or not 1 <= len(r) <= REACTION_MAX_CHARS
            or any(ch.isspace() or ch < " " for ch in r)):
        raise ValueError(f"'reaction' must be 1-{REACTION_MAX_CHARS} chars with no spaces (an emoji or short name)")
    if not isinstance(p["on"], bool):
        raise ValueError("'on' must be true (add) or false (remove)")
    return p


def _posts_known(post_ids, db_path: Path = None) -> dict:
    """post_id -> {"author_pubkey", "text", "ts_ms"} for the ids this hub holds a KICKBACK_POST for."""
    db_path = db_path or _db_path()
    ids = list(post_ids)
    if not ids or not db_path.exists():
        return {}
    marks = ",".join("?" for _ in ids)
    conn = sqlite3.connect(str(db_path))
    try:
        rows = conn.execute(
            "SELECT event_id, author_pubkey, payload_json, timestamp, ts_ms FROM events WHERE action = ? AND "
            f"(event_id IN ({marks}) OR json_extract(payload_json, '$.app_event_id') IN ({marks}))",
            (POST_ACTION, *ids, *ids)).fetchall()
    finally:
        conn.close()
    out = {}
    for eid, author, pj, ts, ts_ms in rows:
        try:
            p = json.loads(pj or "{}")
        except ValueError:
            continue
        key = p.get("app_event_id") if p.get("app_event_id") in ids else eid
        out[key] = {"author_pubkey": p.get("app_author_pubkey") or author, "text": str(p.get("text", ""))[:280],
                    "ts_ms": int(ts_ms) if ts_ms is not None else int(round(float(ts) * 1000))}
    return out


def _social_rows(post_ids, db_path: Path = None):
    """(comments, reactions) person-signed and schema-valid, for the given post ids, oldest first."""
    ids = list(post_ids)
    marks = ",".join("?" for _ in ids)
    rows = _user_rows((COMMENT_ACTION, REACTION_ACTION), f"json_extract(payload_json, '$.post_id') IN ({marks})",
                      tuple(ids), db_path)
    comments, reactions = [], []
    for e in rows:
        try:
            if e["action"] == COMMENT_ACTION:
                validate_comment(e["payload"])
                comments.append(e)
            else:
                validate_reaction(e["payload"])
                reactions.append(e)
        except ValueError:
            continue
    return comments, reactions


def _reaction_state(reactions) -> dict:
    """(post_id, author, reaction) -> on, latest signed ts wins (ties: later arrival)."""
    state = {}
    for e in reactions:
        p = e["payload"]
        k = (p["post_id"], e["author_pubkey"], p["reaction"])
        cur = state.get(k)
        if cur is None or e["ts"] >= cur[0]:
            state[k] = (e["ts"], p["on"])
    return state


def _reaction_counts(state: dict, post_id: str, viewer: str = None) -> tuple:
    counts, mine = {}, []
    for (pid, author, r), (_ts, on) in state.items():
        if pid == post_id and on:
            counts[r] = counts.get(r, 0) + 1
            if viewer and author == viewer:
                mine.append(r)
    return dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))), sorted(mine)


def social_thread(query: str) -> tuple:
    try:
        params = _query_args(query, {"post_id", "limit", "viewer"})
        post_id = _event_id_field((params.get("post_id") or [""])[-1], "post_id")
        limit = _feed_int(params, "limit")
        viewer = (params.get("viewer") or [None])[-1]
        if viewer is not None:
            viewer = credit_account(viewer, allow_treasury=False)
    except ValueError as e:
        return {"status": "ERROR", "message": str(e)}, 400
    limit = 200 if limit is None else max(1, min(limit, 500))
    comments, reactions = _social_rows([post_id])
    profiles = latest_profiles()
    def who(pk):
        prof = profiles.get(pk)
        return handle_display(prof["payload"]["handle"], pk) if prof else None
    out = [{"event_id": e["event_id"], "author_pubkey": e["author_pubkey"], "handle_display": who(e["author_pubkey"]),
            "text": e["payload"]["text"], "reply_to": e["payload"].get("reply_to"), "ts_ms": e["ts"],
            "origin": e["origin"], "verified": True} for e in comments]
    out.sort(key=lambda c: (c["ts_ms"], c["event_id"]))
    counts, mine = _reaction_counts(_reaction_state(reactions), post_id, viewer)
    post = _posts_known([post_id]).get(post_id)
    return {"status": "OK", "post_id": post_id, "post_known": post is not None, "post": post,
            "comment_count": len(out), "has_more": len(out) > limit, "comments": out[:limit],
            "reactions": counts, **({"my_reactions": mine} if viewer else {})}, 200


def social_counts(query: str) -> tuple:
    try:
        params = _query_args(query, {"post_ids", "viewer"})
        raw = (params.get("post_ids") or [""])[-1]
        ids = [x for x in (s.strip() for s in raw.split(",")) if x]
        if not ids:
            raise ValueError("'post_ids' is required (comma-separated event ids)")
        if len(ids) > SOCIAL_COUNTS_MAX_IDS:
            raise ValueError(f"at most {SOCIAL_COUNTS_MAX_IDS} post_ids per call")
        ids = list(dict.fromkeys(_event_id_field(i, "post_ids") for i in ids))
        viewer = (params.get("viewer") or [None])[-1]
        if viewer is not None:
            viewer = credit_account(viewer, allow_treasury=False)
    except ValueError as e:
        return {"status": "ERROR", "message": str(e)}, 400
    comments, reactions = _social_rows(ids)
    state = _reaction_state(reactions)
    per = {}
    for pid in ids:
        counts, mine = _reaction_counts(state, pid, viewer)
        per[pid] = {"comments": sum(1 for c in comments if c["payload"]["post_id"] == pid), "reactions": counts,
                    **({"my_reactions": mine} if viewer else {})}
    return {"status": "OK", "posts": per}, 200


RESERVED_USER_ACTIONS[COMMENT_ACTION] = "/api/social/comment"
RESERVED_USER_ACTIONS[REACTION_ACTION] = "/api/social/react"

# --- Continuity-Engine social profile import (v8.23.0): person-signed, schema-checked ---------------
# kiroba/Continuity-Engine integrations/continuity_social_import_engine.py signs a PROFILE_SOCIAL_IMPORT
# event with the person's Ed25519 key in the canonical envelope (same as profiles). The payload is the
# engine's import_external_profile() output, checked field by field here: blind-hashed contacts only
# (sha256 hex, never raw emails or phone numbers), a hard cap on contacts and on the body. Stored as
# signed and relayed like other person-signed events; there is no read endpoint yet (the events show in
# /api/events/feed). See Admin/docs/SOCIAL_IMPORT.md.
SOCIAL_IMPORT_ACTION = "PROFILE_SOCIAL_IMPORT"
SOCIAL_IMPORT_MAX_BYTES = 128 * 1024        # whole POST body
SOCIAL_IMPORT_MAX_CONTACTS = 500
SOCIAL_IMPORT_FIELDS = {"import_event_id", "platform_source", "external_handle", "imported_bio",
                        "total_contacts_imported", "contact_blind_hashes", "fanbase_bootstrap_status"}
SOCIAL_IMPORT_CONTACT_FIELDS = {"display_name", "blind_hash", "platform"}
SOCIAL_IMPORT_STATUSES = {"PENDING_P2P_MATCHING"}
SOCIAL_IMPORT_TEXT = {"platform_source": 32, "external_handle": 100, "imported_bio": 1000}
SOCIAL_IMPORT_NAME_MAX = 64
_UUID4_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
_BLIND_HASH_RE = re.compile(r"[0-9a-f]{64}")


def _trimmed_text(value, name: str, max_len: int, multiline: bool = False, allow_empty: bool = False) -> str:
    if _clean_text(value, name, max_len, multiline=multiline) != value:
        raise ValueError(f"'{name}' has control characters or surrounding spaces; send it trimmed")
    if not allow_empty and not value:
        raise ValueError(f"'{name}' must be a non-empty string")
    return value


def validate_social_import(p) -> dict:
    if not isinstance(p, dict):
        raise ValueError("payload must be an object")
    if set(p) != SOCIAL_IMPORT_FIELDS:
        missing, unknown = SOCIAL_IMPORT_FIELDS - set(p), set(p) - SOCIAL_IMPORT_FIELDS
        raise ValueError("social import payload fields are exactly " + ", ".join(sorted(SOCIAL_IMPORT_FIELDS))
                         + (f" (unknown: {', '.join(sorted(unknown))})" if unknown else "")
                         + (f" (missing: {', '.join(sorted(missing))})" if missing else ""))
    if not isinstance(p["import_event_id"], str) or not _UUID4_RE.fullmatch(p["import_event_id"]):
        raise ValueError("'import_event_id' must be a lowercase UUID4 string")
    _trimmed_text(p["platform_source"], "platform_source", SOCIAL_IMPORT_TEXT["platform_source"])
    if p["platform_source"] != p["platform_source"].upper():
        raise ValueError("'platform_source' must be upper case (e.g. X_TWITTER)")
    _trimmed_text(p["external_handle"], "external_handle", SOCIAL_IMPORT_TEXT["external_handle"])
    _trimmed_text(p["imported_bio"], "imported_bio", SOCIAL_IMPORT_TEXT["imported_bio"], multiline=True,
                  allow_empty=True)
    if p["fanbase_bootstrap_status"] not in SOCIAL_IMPORT_STATUSES:
        raise ValueError(f"'fanbase_bootstrap_status' must be one of: {', '.join(sorted(SOCIAL_IMPORT_STATUSES))}")
    contacts = p["contact_blind_hashes"]
    if not isinstance(contacts, list):
        raise ValueError("'contact_blind_hashes' must be a list")
    if len(contacts) > SOCIAL_IMPORT_MAX_CONTACTS:
        raise ValueError(f"at most {SOCIAL_IMPORT_MAX_CONTACTS} contacts per import event")
    n = p["total_contacts_imported"]
    if not isinstance(n, int) or isinstance(n, bool) or n != len(contacts):
        raise ValueError("'total_contacts_imported' must be the number of entries in 'contact_blind_hashes'")
    for i, c in enumerate(contacts):
        if not isinstance(c, dict) or set(c) != SOCIAL_IMPORT_CONTACT_FIELDS:
            raise ValueError(f"contact {i}: fields are exactly display_name, blind_hash, platform")
        _trimmed_text(c["display_name"], f"contact {i} display_name", SOCIAL_IMPORT_NAME_MAX, allow_empty=True)
        if not isinstance(c["blind_hash"], str) or not _BLIND_HASH_RE.fullmatch(c["blind_hash"]):
            raise ValueError(f"contact {i}: 'blind_hash' must be 64 lowercase hex (sha256), never a raw identifier")
        if not isinstance(c["platform"], str) or c["platform"].upper() != p["platform_source"]:
            raise ValueError(f"contact {i}: 'platform' must match 'platform_source'")
    return p


RESERVED_USER_ACTIONS[SOCIAL_IMPORT_ACTION] = "/api/profile/social-import"

# --- Omni Credits TEST ledger (v8.10.0): closed-loop, replayed from signed chain events -----------
# Every ledger entry is a node-signed chain event with action "credit_entry", appended through the
# same process_and_store_event path as /api/events/append (not relayed on arrival). There is no balance
# table: balances are derived by replaying this node's own credit_entry events in chain order, and
# every entry's hash and Ed25519 signature are re-checked on each replay. TEST credits only: no cash
# value, nothing is redeemable, and every endpoint is loopback only (see Admin/docs/CREDITS_LEDGER.md).
CREDIT_ACTION = "credit_entry"
CREDIT_TREASURY = "treasury"
CREDIT_KINDS = ("grant", "transfer", "purchase", "reset", "tip")
CREDIT_SIGNED_KINDS = ("transfer", "purchase", "tip")
CREDIT_TRANSFER_TYPE = "omni.credits.transfer.v1"
CREDIT_TRANSFER_FIELDS = {"type", "from", "to", "amount", "kind", "memo", "ref", "nonce", "ts", "sig"}
CREDIT_TRANSFER_WINDOW_MS = 600_000          # signed ts must be within 10 min of the hub clock
_CREDIT_NONCE_RE = re.compile(r"[0-9a-f]{16,64}")
_CREDIT_REF_RE = re.compile(r"[A-Za-z0-9_.:-]{1,80}")
CREDITS_REQUIRE_SIGNED = os.environ.get("OMNI_CREDITS_REQUIRE_SIGNED", "").strip().lower() in ("1", "true", "yes")
CREDIT_MAX_AMOUNT = 1_000_000
CREDIT_WELCOME_AMOUNT = 1000
CREDIT_WELCOME_MEMO = "welcome grant: 1,000 test credits, no cash value"
CREDIT_MEMO_MAX = 200
CREDIT_BODY_MAX_BYTES = 4 * 1024
CREDIT_FEE_BPS_ENV = "OMNI_TREASURY_FEE_BPS"
_PUBKEY_RE = re.compile(r"[0-9a-f]{64}")
_CREDIT_HISTORY_ARGS = {"pubkey", "limit"}
CREDITS_LOCK = threading.Lock()   # replay + overdraft check + append is one critical section

def treasury_fee_bps(value=None) -> int:
    """Treasury fee in basis points (0-10000) from $OMNI_TREASURY_FEE_BPS. Unset/bad -> 0."""
    raw = (os.environ.get(CREDIT_FEE_BPS_ENV, "") if value is None else str(value)).strip()
    return int(raw) if raw.isdigit() and int(raw) <= 10000 else 0

TREASURY_FEE_BPS = treasury_fee_bps()

class LedgerIntegrityError(Exception):
    def __init__(self, event_id: str, reason: str):
        super().__init__(f"credit entry {event_id} failed verification: {reason}")
        self.event_id, self.reason = event_id, reason

def credit_account(value, allow_treasury: bool = True) -> str:
    """A 64-hex Ed25519 pubkey (lower-cased) or "treasury". Raises ValueError."""
    if not isinstance(value, str):
        raise ValueError("account must be a 64-hex pubkey string")
    v = value.strip().lower()
    if allow_treasury and v == CREDIT_TREASURY:
        return v
    if not _PUBKEY_RE.fullmatch(v):
        raise ValueError("account must be a 64-hex Ed25519 pubkey" + (' or "treasury"' if allow_treasury else ""))
    return v

def credit_amount(value, name: str = "amount", allow_zero: bool = False) -> int:
    """Integer credits, 0 < n <= 1,000,000 (fee may be 0). Floats, strings and bools are rejected."""
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(f"'{name}' must be an integer number of credits")
    if value < 0 or (value == 0 and not allow_zero):
        raise ValueError(f"'{name}' must be greater than 0")
    if value > CREDIT_MAX_AMOUNT:
        raise ValueError(f"'{name}' is over the {CREDIT_MAX_AMOUNT:,} credit limit")
    return value

def credit_memo(value) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValueError("'memo' must be a string")
    v = "".join(ch for ch in value if ch >= " ").strip()
    if len(v) > CREDIT_MEMO_MAX:
        raise ValueError(f"'memo' is longer than {CREDIT_MEMO_MAX} characters")
    return v

def validate_credit_payload(p) -> dict:
    """Schema check used both before append and on every replayed entry."""
    if not isinstance(p, dict):
        raise ValueError("payload is not an object")
    base = {"kind", "from", "to", "amount", "fee", "memo", "test_only"}
    if not base <= set(p) or set(p) - base - {"ref", "auth"}:
        raise ValueError("payload fields are not kind/from/to/amount/fee/memo/test_only[/ref/auth]")
    if p["kind"] not in CREDIT_KINDS:
        raise ValueError(f"unknown kind {p['kind']!r}")
    if p["test_only"] is not True:
        raise ValueError("test_only must be true")
    frm, to = credit_account(p["from"]), credit_account(p["to"])
    amount = credit_amount(p["amount"])
    fee = credit_amount(p["fee"], "fee", allow_zero=True)
    if fee > amount:
        raise ValueError("fee is larger than amount")
    if frm == to:
        raise ValueError("from and to are the same account")
    if p["kind"] == "grant" and (frm != CREDIT_TREASURY or to == CREDIT_TREASURY or fee):
        raise ValueError("a grant goes from treasury to a pubkey with no fee")
    if p["kind"] == "reset" and (frm == CREDIT_TREASURY or to != CREDIT_TREASURY or fee):
        raise ValueError("a reset returns a pubkey's balance to treasury with no fee")
    if p["kind"] in CREDIT_SIGNED_KINDS and frm == CREDIT_TREASURY:
        raise ValueError("transfers, purchases and tips must come from a pubkey")
    if p["kind"] == "tip" and ("ref" not in p or to == CREDIT_TREASURY):
        raise ValueError("a tip goes to a pubkey and names what it tips (ref, e.g. a post id)")
    if "ref" in p and (not isinstance(p["ref"], str) or not _CREDIT_REF_RE.fullmatch(p["ref"])):
        raise ValueError("'ref' must be 1-80 chars of A-Z a-z 0-9 _ . : -")
    credit_memo(p["memo"])
    if "auth" in p:
        verify_transfer_auth(p)
    return p

def credit_transfer_message(p: dict, auth: dict) -> dict:
    """The exact object the "from" key signed for a ledger entry (fee excluded: the hub sets it)."""
    msg = {"type": auth["type"], "from": p["from"], "to": p["to"], "amount": p["amount"], "kind": p["kind"],
           "memo": p["memo"], "nonce": auth["nonce"], "ts": auth["ts"]}
    if "ref" in p:
        msg["ref"] = p["ref"]
    return msg

def credit_signing_bytes(msg: dict) -> bytes:
    return json.dumps({k: v for k, v in msg.items() if k != "sig"}, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")

def verify_transfer_auth(p: dict):
    """Raises ValueError unless entry p carries the "from" key's valid signature over its own fields."""
    auth = p["auth"]
    if not isinstance(auth, dict) or set(auth) != {"type", "nonce", "ts", "sig"}:
        raise ValueError("auth must be exactly type/nonce/ts/sig")
    if auth["type"] != CREDIT_TRANSFER_TYPE:
        raise ValueError(f"auth type must be {CREDIT_TRANSFER_TYPE}")
    if not isinstance(auth["nonce"], str) or not _CREDIT_NONCE_RE.fullmatch(auth["nonce"]):
        raise ValueError("'nonce' must be 16-64 lowercase hex chars")
    if not isinstance(auth["ts"], int) or isinstance(auth["ts"], bool) or auth["ts"] < 0:
        raise ValueError("'ts' must be an integer (milliseconds)")
    if not isinstance(auth["sig"], str) or not _USER_SIG_RE.fullmatch(auth["sig"]):
        raise ValueError("'sig' must be a 128-char lowercase hex Ed25519 signature")
    if p["kind"] not in CREDIT_SIGNED_KINDS or p["from"] == CREDIT_TREASURY:
        raise ValueError("only transfers, purchases and tips from a pubkey are signed")
    if not _ed25519_ok(p["from"], auth["sig"], credit_signing_bytes(credit_transfer_message(p, auth))):
        raise ValueError("bad signature: must be by 'from' over type/from/to/amount/kind/memo/nonce/ts[/ref]")

def _verify_credit_row(row):
    """Returns the payload of a stored credit_entry row, or raises LedgerIntegrityError."""
    rowid, event_id, author, prev_hash, timestamp, payload_json, signature, ts_ms = row
    try:
        payload = json.loads(payload_json or "{}")
    except ValueError:
        raise LedgerIntegrityError(event_id, "payload is not JSON")
    time_fields = {"ts": int(ts_ms)} if ts_ms is not None else {"timestamp": timestamp}
    recomputed = compute_canonical_event_id(CREDIT_ACTION, author, payload, prev_hash, timestamp,
                                            int(ts_ms) if ts_ms is not None else None)
    if recomputed != event_id:
        raise LedgerIntegrityError(event_id, "content hash does not match event_id")
    if not signature or not verify_event({"action": CREDIT_ACTION, "author_pubkey": author, "payload": payload,
                                          "previous_hash": prev_hash, **time_fields, "signature": signature}):
        raise LedgerIntegrityError(event_id, "bad Ed25519 signature")
    try:
        validate_credit_payload(payload)
    except ValueError as e:
        raise LedgerIntegrityError(event_id, f"bad entry: {e}")
    return payload

def replay_credit_ledger(db_path: Path = None) -> dict:
    """Replays this node's credit_entry events in chain (row) order. Entries authored by any other key
    (e.g. a peer's copy arriving through sync) are ignored: each node's ledger is its own.
    Raises LedgerIntegrityError if any entry fails its hash, signature or schema check."""
    db_path = db_path or _db_path()
    balances, welcomed, entries = {}, set(), []
    if db_path.exists():
        conn = sqlite3.connect(str(db_path))
        try:
            rows = conn.execute("SELECT id, event_id, author_pubkey, previous_hash, timestamp, payload_json, "
                                "signature, ts_ms FROM events WHERE action = ? AND author_pubkey = ? "
                                "ORDER BY id ASC", (CREDIT_ACTION, STATE.node_id)).fetchall()
        finally:
            conn.close()
        for row in rows:
            p = _verify_credit_row(row)
            frm, to, amount, fee = p["from"], p["to"], p["amount"], p["fee"]
            if frm != CREDIT_TREASURY:            # treasury grants are issuance, not a debit
                balances[frm] = balances.get(frm, 0) - amount
            balances[to] = balances.get(to, 0) + amount - fee
            if fee:
                balances[CREDIT_TREASURY] = balances.get(CREDIT_TREASURY, 0) + fee
            if p["kind"] == "grant" and p["memo"] == CREDIT_WELCOME_MEMO:
                welcomed.add(to)
            entries.append({"id": row[0], "event_id": row[1], "ts_ms": int(row[7]) if row[7] is not None
                            else int(round(float(row[4]) * 1000)), "verified": True, **p})
    for acct, bal in balances.items():   # cannot happen through the API; a valid-but-negative chain is corrupt
        if bal < 0 and acct != CREDIT_TREASURY:
            raise LedgerIntegrityError("-", f"replayed balance for {acct[:12]}... is negative")
    return {"balances": balances, "welcomed": welcomed, "entries": entries}

def _append_credit(kind: str, frm: str, to: str, amount: int, fee: int = 0, memo: str = "",
                   ref: str = None, auth: dict = None) -> tuple:
    payload = {"kind": kind, "from": frm, "to": to, "amount": amount, "fee": fee, "memo": memo, "test_only": True}
    if ref is not None:
        payload["ref"] = ref
    if auth is not None:
        payload["auth"] = auth
    payload = validate_credit_payload(payload)
    resp, status = process_and_store_event({"action": CREDIT_ACTION, "payload": payload},
                                           origin_peer=None, relay=False)
    if status == 200:
        resp = {"status": "SUCCESS", "event_id": resp.get("event_id"), "entry": payload}
    return resp, status

def _ensure_welcome_locked(pubkey: str, ledger: dict) -> dict:
    """Caller holds CREDITS_LOCK. Issues the one-time welcome grant; returns the (re)played ledger."""
    if pubkey == CREDIT_TREASURY or pubkey in ledger["welcomed"]:
        return ledger
    resp, status = _append_credit("grant", CREDIT_TREASURY, pubkey, CREDIT_WELCOME_AMOUNT, 0, CREDIT_WELCOME_MEMO)
    if status != 200:
        raise RuntimeError(f"welcome grant failed: {resp.get('message')}")
    return replay_credit_ledger()

def credits_balance(pubkey, grant_welcome: bool = True) -> tuple:
    """grant_welcome=False (remote hub lookups, v8.15.0): never writes; an unclaimed welcome grant is
    reported as welcome_pending and counted in "available" (it is issued on the key's first signed send)."""
    try:
        acct = credit_account(pubkey)
    except ValueError as e:
        return {"status": "ERROR", "message": str(e)}, 400
    with CREDITS_LOCK:
        ledger = replay_credit_ledger()
        if grant_welcome:
            ledger = _ensure_welcome_locked(acct, ledger)
    bal = ledger["balances"].get(acct, 0)
    pending = acct != CREDIT_TREASURY and acct not in ledger["welcomed"]
    return {"status": "OK", "pubkey": acct, "balance": bal, "test_only": True,
            "available": bal + (CREDIT_WELCOME_AMOUNT if pending else 0), "welcome_pending": pending,
            "note": "test credits, no cash value", "fee_bps": TREASURY_FEE_BPS,
            "entries_replayed": len(ledger["entries"]), "version": VERSION}, 200

def credits_history(query: str) -> tuple:
    params = urllib.parse.parse_qs(query or "", keep_blank_values=True)
    unknown = set(params) - _CREDIT_HISTORY_ARGS
    if unknown:
        return {"status": "ERROR", "message": f"unknown parameter(s): {', '.join(sorted(unknown))}"}, 400
    try:
        acct = credit_account((params.get("pubkey") or [""])[-1])
        limit = _feed_int(params, "limit")
    except ValueError as e:
        return {"status": "ERROR", "message": str(e)}, 400
    limit = FEED_DEFAULT_LIMIT if limit is None else max(1, min(limit, FEED_MAX_LIMIT))
    ledger = replay_credit_ledger()
    running, mine = 0, []
    for e in ledger["entries"]:
        delta = 0
        if acct == CREDIT_TREASURY:
            if e["to"] != CREDIT_TREASURY and not e["fee"]:
                continue                  # grants are issuance: they never debit the treasury
            delta = e["fee"] + (e["amount"] if e["to"] == CREDIT_TREASURY else 0)
        else:
            if acct not in (e["from"], e["to"]):
                continue
            if e["from"] == acct:
                delta -= e["amount"]
            if e["to"] == acct:
                delta += e["amount"] - e["fee"]
        running += delta
        mine.append(dict(e, delta=delta, balance_after=running))
    mine.reverse()   # newest first
    return {"status": "OK", "pubkey": acct, "balance": ledger["balances"].get(acct, 0), "test_only": True,
            "count": min(len(mine), limit), "has_more": len(mine) > limit, "entries": mine[:limit]}, 200

def credits_send(data) -> tuple:
    """Signed transfer (v8.15.0). Body: {"type": "omni.credits.transfer.v1", "from", "to", "amount",
    "kind": transfer|purchase|tip, "memo", "ref"?, "nonce", "ts", "sig"}; sig by "from" over every
    field except sig (sorted-key compact JSON, raw UTF-8). Node-local double-spend rules: one ledger,
    one lock; (from, nonce) can be applied once ever (identical retry -> ALREADY_APPLIED, same nonce with
    other content -> 409); amount <= balance."""
    if not isinstance(data, dict):
        return {"status": "ERROR", "message": "body must be a JSON object"}, 400
    try:
        unknown = set(data) - CREDIT_TRANSFER_FIELDS
        if unknown:
            raise ValueError(f"unknown field(s): {', '.join(sorted(unknown))}")
        missing = {"type", "from", "to", "amount", "kind", "memo", "nonce", "ts", "sig"} - set(data)
        if missing:
            raise ValueError(f"missing field(s): {', '.join(sorted(missing))}")
        if data["kind"] not in CREDIT_SIGNED_KINDS:
            raise ValueError("'kind' must be transfer, purchase or tip")
        frm = credit_account(data["from"], allow_treasury=False)
        to = credit_account(data["to"])
        if frm != data["from"] or to != data["to"]:
            raise ValueError("pubkeys must be lowercase (they are part of the signed bytes)")
        amount = credit_amount(data["amount"])
        if credit_memo(data["memo"]) != data["memo"]:
            raise ValueError("'memo' must be trimmed with no control characters (it is signed as sent)")
        if frm == to:
            raise ValueError("from and to are the same account")
        auth = {"type": data["type"], "nonce": data["nonce"], "ts": data["ts"], "sig": data["sig"]}
        entry = {"kind": data["kind"], "from": frm, "to": to, "amount": amount, "fee": 0, "memo": data["memo"],
                 "test_only": True, "auth": auth, **({"ref": data["ref"]} if "ref" in data else {})}
        validate_credit_payload(entry)   # schema + tip/ref rules + the signature itself
        if abs(now_ms() - data["ts"]) > CREDIT_TRANSFER_WINDOW_MS:
            raise PermissionError("stale or future 'ts' (must be within 10 minutes of the hub clock)")
    except PermissionError as e:
        TELEMETRY.inc("credits_send_rejected")
        return {"status": "ERROR", "message": str(e)}, 401
    except ValueError as e:
        TELEMETRY.inc("credits_send_rejected")
        status = 401 if str(e).startswith("bad signature") else 400
        return {"status": "ERROR", "message": str(e)}, status
    fee = 0 if to == CREDIT_TREASURY else amount * TREASURY_FEE_BPS // 10000
    with CREDITS_LOCK:
        ledger = replay_credit_ledger()
        for e in ledger["entries"]:
            a = e.get("auth")
            if a and e["from"] == frm and a["nonce"] == auth["nonce"]:
                if a["sig"] == auth["sig"]:
                    return {"status": "SUCCESS", "result": "ALREADY_APPLIED", "event_id": e["event_id"],
                            "balance": ledger["balances"].get(frm, 0)}, 200
                TELEMETRY.inc("credits_send_double_spend")
                return {"status": "ERROR", "message": "nonce already used by another transfer from this key"}, 409
        ledger = _ensure_welcome_locked(frm, ledger)
        have = ledger["balances"].get(frm, 0)
        if amount > have:
            return {"status": "ERROR", "message": f"insufficient test credits: balance {have}, need {amount}",
                    "balance": have}, 409
        resp, status = _append_credit(data["kind"], frm, to, amount, fee, data["memo"],
                                      ref=data.get("ref"), auth=auth)
        if status == 200:
            resp["balance"] = have - amount
            TELEMETRY.inc("credits_send_ok")
    return resp, status

def credits_transfer(data) -> tuple:
    """Unsigned, loopback only (v8.10.0; refused when OMNI_CREDITS_REQUIRE_SIGNED=1). Body: {"from": pubkey, "to": pubkey|"treasury", "amount": int, "memo"?: str, "kind"?: transfer|purchase}.
    The Treasury fee (OMNI_TREASURY_FEE_BPS of amount, rounded down) comes out of what the recipient gets."""
    if CREDITS_REQUIRE_SIGNED:
        return {"status": "ERROR", "message": "unsigned transfers are off (OMNI_CREDITS_REQUIRE_SIGNED=1); "
                                              "use POST /api/credits/send"}, 403
    if not isinstance(data, dict):
        return {"status": "ERROR", "message": "body must be a JSON object"}, 400
    unknown = set(data) - {"from", "to", "amount", "memo", "kind"}
    if unknown:
        return {"status": "ERROR", "message": f"unknown field(s): {', '.join(sorted(unknown))}"}, 400
    try:
        kind = data.get("kind", "transfer")
        if kind not in ("transfer", "purchase"):
            raise ValueError("'kind' must be transfer or purchase")
        frm = credit_account(data.get("from"), allow_treasury=False)
        to = credit_account(data.get("to"))
        amount = credit_amount(data.get("amount"))
        memo = credit_memo(data.get("memo"))
        if frm == to:
            raise ValueError("from and to are the same account")
    except ValueError as e:
        return {"status": "ERROR", "message": str(e)}, 400
    fee = 0 if to == CREDIT_TREASURY else amount * TREASURY_FEE_BPS // 10000
    with CREDITS_LOCK:
        ledger = _ensure_welcome_locked(frm, replay_credit_ledger())
        have = ledger["balances"].get(frm, 0)
        if amount > have:
            return {"status": "ERROR", "message": f"insufficient test credits: balance {have}, need {amount}",
                    "balance": have}, 409
        resp, status = _append_credit(kind, frm, to, amount, fee, memo)
        if status == 200:
            resp["balance"] = have - amount
    return resp, status

def credits_grant(data) -> tuple:
    """Admin (loopback only). {"to": pubkey, "amount": int, "memo"?} grants from treasury;
    {"kind": "reset", "pubkey": pubkey, "memo"?} returns that pubkey's whole balance to treasury."""
    if not isinstance(data, dict):
        return {"status": "ERROR", "message": "body must be a JSON object"}, 400
    kind = data.get("kind", "grant")
    try:
        if kind == "grant":
            unknown = set(data) - {"kind", "to", "amount", "memo"}
            if unknown:
                raise ValueError(f"unknown field(s): {', '.join(sorted(unknown))}")
            to = credit_account(data.get("to"), allow_treasury=False)
            amount = credit_amount(data.get("amount"))
            memo = credit_memo(data.get("memo")) or "admin test grant, no cash value"
            if memo == CREDIT_WELCOME_MEMO:
                raise ValueError("that memo is reserved for the welcome grant")
        elif kind == "reset":
            unknown = set(data) - {"kind", "pubkey", "memo"}
            if unknown:
                raise ValueError(f"unknown field(s): {', '.join(sorted(unknown))}")
            acct = credit_account(data.get("pubkey"), allow_treasury=False)
            memo = credit_memo(data.get("memo")) or "test reset"
        else:
            raise ValueError("'kind' must be grant or reset")
    except ValueError as e:
        return {"status": "ERROR", "message": str(e)}, 400
    with CREDITS_LOCK:
        ledger = replay_credit_ledger()
        if kind == "grant":
            return _append_credit("grant", CREDIT_TREASURY, to, amount, 0, memo)
        have = ledger["balances"].get(acct, 0)
        if have <= 0:
            return {"status": "SUCCESS", "result": "NOTHING_TO_RESET", "balance": 0}, 200
        return _append_credit("reset", acct, CREDIT_TREASURY, have, 0, memo)

# --- OmniCast signaling mailbox (v8.11.0): short-lived, signed WebRTC signaling ---------------------
# A tiny store-and-forward mailbox so two phones that can only reach the hub (Tailscale node sharing)
# can swap WebRTC offer/answer/ICE. Memory only: never written to the event log or SQLite, never
# relayed to peers, gone after SIGNAL_TTL_S or on delivery, and gone on restart. Every message is
# Ed25519-signed by its sender over canonical fields and the signature is handed to the recipient, so
# the recipient can re-verify end to end (the hub can't alter an SDP without breaking it). Payloads
# are never logged. See Admin/docs/OMNICAST_SIGNALING.md.
SIGNAL_TTL_S = min(300.0, max(1.0, _env_float("OMNI_SIGNAL_TTL", 60.0)))  # undelivered messages expire (tests shorten it)
SIGNAL_TS_WINDOW_MS = 120_000           # request ts must be within +/-120 s of the hub clock
SIGNAL_MAX_BODY_BYTES = 16 * 1024       # whole POST body
SIGNAL_MAX_PAYLOAD_CHARS = 14 * 1024    # SDP / ICE JSON string inside it
SIGNAL_MAX_PER_RECIPIENT = 64           # queued, undelivered messages per recipient
SIGNAL_MAX_TOTAL = 4096                 # queued messages across all recipients
SIGNAL_MAX_LONG_POLL_S = 25.0
SIGNAL_MAX_WAITERS = 64                 # concurrent long-polls; beyond this a poll returns at once
SIGNAL_RATE_BURST = 40.0                # per-sender token bucket: burst of 40 sends ...
SIGNAL_RATE_PER_S = 10.0                # ... refilled at 10 per second (ICE trickle is bursty)
SIGNAL_SEEN_MAX = 50_000                # remembered signatures (replay guard)
SIGNAL_KINDS = ("offer", "answer", "ice", "hangup", "ring")
SIGNAL_SEND_TYPE = "omnicast.signal.v1"
SIGNAL_POLL_TYPE = "omnicast.poll.v1"
SIGNAL_ICE_TYPE = "omnicast.ice-config.v1"
SIGNAL_SEND_FIELDS = {"to", "from", "call_id", "kind", "payload", "ts", "sig"}
_SIGNAL_POLL_ARGS = {"to", "since", "ts", "sig", "wait", "epoch"}
_SIGNAL_EPOCH_RE = re.compile(r"[0-9a-f]{16}")
_SIGNAL_ICE_ARGS = {"pubkey", "ts", "sig"}
_PUBKEY_RE = re.compile(r"[0-9a-f]{64}")
_SIG_RE = re.compile(r"[0-9a-f]{128}")
_CALL_ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")

TURN_URLS_ENV = "OMNI_TURN_URLS"        # e.g. "turn:100.101.102.103:3478?transport=udp,turn:100.101.102.103:3478?transport=tcp"
TURN_SECRET_ENV = "OMNI_TURN_SECRET"    # same value as the TURN server's shared secret (eturnal "secret")
STUN_URLS_ENV = "OMNI_STUN_URLS"        # optional override of the default public STUN server
TURN_TTL_ENV = "OMNI_TURN_TTL"          # seconds the TURN credential is valid (default 3600)
DEFAULT_STUN_URLS = ("stun:stun.l.google.com:19302",)
TURN_TTL_DEFAULT = 3600


class SignalError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status, self.message = status, message


def signal_send_bytes(msg: dict) -> bytes:
    """Bytes the sender signs for POST /api/signal/send (sorted-key compact JSON, raw UTF-8, int-ms ts)."""
    return json.dumps({"type": SIGNAL_SEND_TYPE, "to": msg["to"], "from": msg["from"],
                       "call_id": msg["call_id"], "kind": msg["kind"], "payload": msg["payload"],
                       "ts": msg["ts"]}, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")   # raw UTF-8, like Dart's jsonEncode


def signal_auth_bytes(kind_type: str, pubkey: str, ts: int) -> bytes:
    """Bytes a key owner signs to poll its mailbox (SIGNAL_POLL_TYPE, field "to") or fetch ICE config
    (SIGNAL_ICE_TYPE, field "pubkey")."""
    field = "to" if kind_type == SIGNAL_POLL_TYPE else "pubkey"
    return json.dumps({"type": kind_type, field: pubkey, "ts": ts},
                      sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _ed25519_ok(pubkey: str, sig: str, data: bytes) -> bool:
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pubkey)).verify(bytes.fromhex(sig), data)
        return True
    except Exception:
        return False


def _signal_ts(value, now: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise SignalError(400, "'ts' must be an integer (milliseconds since epoch)")
    if abs(now - value) > SIGNAL_TS_WINDOW_MS:
        raise SignalError(401, "stale or future 'ts' (must be within 120 s of the hub clock)")
    return value


def _signal_pubkey(value, name: str) -> str:
    if not isinstance(value, str) or not _PUBKEY_RE.fullmatch(value):
        raise SignalError(400, f"'{name}' must be a 64-char lowercase hex Ed25519 public key")
    return value


def _signal_sig(value) -> str:
    if not isinstance(value, str) or not _SIG_RE.fullmatch(value):
        raise SignalError(400, "'sig' must be a 128-char lowercase hex Ed25519 signature")
    return value


def validate_signal_message(data, now: int = None) -> dict:
    """The message to queue for a POST /api/signal/send body, or SignalError. Field whitelist, types,
    sizes, ts window, then the sender's signature (checked last, after the cheap checks)."""
    now = now_ms() if now is None else now
    if not isinstance(data, dict):
        raise SignalError(400, "body must be a JSON object")
    unknown = set(data) - SIGNAL_SEND_FIELDS
    if unknown:
        raise SignalError(400, f"unknown field(s): {', '.join(sorted(unknown))}")
    missing = SIGNAL_SEND_FIELDS - set(data)
    if missing:
        raise SignalError(400, f"missing field(s): {', '.join(sorted(missing))}")
    msg = {"to": _signal_pubkey(data["to"], "to"), "from": _signal_pubkey(data["from"], "from")}
    if not isinstance(data["call_id"], str) or not _CALL_ID_RE.fullmatch(data["call_id"]):
        raise SignalError(400, "'call_id' must be 1-64 chars of A-Z a-z 0-9 _ . : -")
    if data["kind"] not in SIGNAL_KINDS:
        raise SignalError(400, f"'kind' must be one of: {', '.join(SIGNAL_KINDS)}")
    if not isinstance(data["payload"], str):
        raise SignalError(400, "'payload' must be a string (SDP, or ICE candidate JSON)")
    if len(data["payload"]) > SIGNAL_MAX_PAYLOAD_CHARS:
        raise SignalError(413, f"'payload' is longer than {SIGNAL_MAX_PAYLOAD_CHARS} characters")
    msg.update(call_id=data["call_id"], kind=data["kind"], payload=data["payload"])
    msg["ts"] = _signal_ts(data["ts"], now)
    msg["sig"] = _signal_sig(data["sig"])
    if not _ed25519_ok(msg["from"], msg["sig"], signal_send_bytes(msg)):
        raise SignalError(401, "bad signature (must be by 'from' over the canonical fields)")
    return msg


class SignalMailbox:
    """In-memory mailboxes keyed by recipient pubkey. Thread-safe; one Condition wakes long-polls."""

    def __init__(self, ttl: float = SIGNAL_TTL_S, clock=time.monotonic):
        self.ttl, self.clock = ttl, clock
        self.cond = threading.Condition()
        self.boxes = {}        # to -> list of queued messages (oldest first)
        self.total = 0
        self.seq = 0           # global, monotonically increasing message cursor (restarts at 0 per run)
        self.epoch = secrets.token_hex(8)   # names this run's cursor space (v8.17.0)
        self.seen = {}         # signature -> forget-after (monotonic): replay guard for send + poll
        self.buckets = {}      # sender pubkey -> [tokens, last_refill]
        self.waiters = 0

    def _purge_locked(self):
        now = self.clock()
        for to in list(self.boxes):
            q = [m for m in self.boxes[to] if m["expires"] > now]
            self.total -= len(self.boxes[to]) - len(q)
            if q:
                self.boxes[to] = q
            else:
                del self.boxes[to]
        if len(self.seen) > SIGNAL_SEEN_MAX // 2:
            self.seen = {s: t for s, t in self.seen.items() if t > now}
        if len(self.buckets) > 10_000:
            self.buckets = {k: b for k, b in self.buckets.items() if now - b[1] < 60}

    def _check_sig_locked(self, sig: str):
        """409 for a signature already used inside the ts window. Ed25519 is deterministic, so
        clients must use a fresh millisecond ts for every request."""
        if self.seen.get(sig, 0) > self.clock():
            raise SignalError(409, "replayed request (this signature was already used)")
        if len(self.seen) >= SIGNAL_SEEN_MAX:
            raise SignalError(503, "signaling replay cache full, try again shortly")

    def _mark_sig_locked(self, sig: str):
        self.seen[sig] = self.clock() + 2 * SIGNAL_TS_WINDOW_MS / 1000.0 + 1

    def _remember_sig_locked(self, sig: str):
        self._check_sig_locked(sig)
        self._mark_sig_locked(sig)

    def _take_token_locked(self, sender: str):
        now = self.clock()
        tokens, last = self.buckets.get(sender, [SIGNAL_RATE_BURST, now])
        tokens = min(SIGNAL_RATE_BURST, tokens + (now - last) * SIGNAL_RATE_PER_S)
        if tokens < 1.0:
            self.buckets[sender] = [tokens, now]
            raise SignalError(429, "rate limited: too many signaling messages from this sender")
        self.buckets[sender] = [tokens - 1.0, now]

    def send(self, msg: dict) -> dict:
        with self.cond:
            self._purge_locked()
            self._check_sig_locked(msg["sig"])
            self._take_token_locked(msg["from"])
            box = self.boxes.get(msg["to"], [])
            if len(box) >= SIGNAL_MAX_PER_RECIPIENT:
                raise SignalError(429, f"recipient mailbox full ({SIGNAL_MAX_PER_RECIPIENT} queued)")
            if self.total >= SIGNAL_MAX_TOTAL:
                raise SignalError(503, "signaling mailbox full, try again shortly")
            self._mark_sig_locked(msg["sig"])
            self.seq += 1
            self.boxes.setdefault(msg["to"], []).append(dict(msg, seq=self.seq, expires=self.clock() + self.ttl))
            self.total += 1
            self.cond.notify_all()
            return {"status": "QUEUED", "seq": self.seq, "epoch": self.epoch, "expires_in": int(self.ttl)}

    def poll(self, to: str, auth_sig: str, since: int = 0, wait: float = 0.0, epoch: str = None) -> dict:
        """Removes and returns every queued message for `to` (seq > since); messages with
        seq <= since are dropped as already received. Long-polls up to `wait` seconds when empty.
        A cursor from another hub run (epoch differs, or since > the current seq) is ignored: since=0."""
        with self.cond:
            cursor_reset = bool(since) and ((epoch is not None and epoch != self.epoch) or since > self.seq)
            if cursor_reset:
                since = 0
            self._purge_locked()
            self._remember_sig_locked(auth_sig)
            deadline = self.clock() + max(0.0, min(wait, SIGNAL_MAX_LONG_POLL_S))
            waiting = False
            try:
                while True:
                    box = self.boxes.pop(to, [])
                    self.total -= len(box)
                    out = [m for m in box if m["seq"] > since]
                    remaining = deadline - self.clock()
                    if out or remaining <= 0:
                        break
                    if not waiting:
                        if self.waiters >= SIGNAL_MAX_WAITERS:
                            break
                        self.waiters += 1
                        waiting = True
                    self.cond.wait(remaining)
                    self._purge_locked()
            finally:
                if waiting:
                    self.waiters -= 1
            msgs = [{k: m[k] for k in ("seq", "from", "to", "call_id", "kind", "payload", "ts", "sig")}
                    for m in out]
            cursor = max([since] + [m["seq"] for m in msgs])
            return {"status": "OK", "messages": msgs, "count": len(msgs), "cursor": cursor, "epoch": self.epoch,
                    "cursor_reset": cursor_reset}

    def stats(self) -> dict:
        with self.cond:
            self._purge_locked()
            return {"queued": self.total, "recipients": len(self.boxes)}


SIGNAL_MAILBOX = SignalMailbox()


def _one(params: dict, name: str, required: bool = True):
    vals = params.get(name)
    if not vals:
        if required:
            raise SignalError(400, f"'{name}' is required")
        return None
    if len(vals) > 1:
        raise SignalError(400, f"'{name}' given more than once")
    return vals[0]


def _int_param(params: dict, name: str, required: bool = True):
    raw = _one(params, name, required)
    if raw is None:
        return None
    if not re.fullmatch(r"\d{1,16}", raw):
        raise SignalError(400, f"'{name}' must be a non-negative integer")
    return int(raw)


def verify_signal_auth(query: str, kind_type: str, key_field: str, allowed: set, now: int = None) -> tuple:
    """(params, pubkey, ts, sig) for a signed GET (poll / ice-config), or SignalError."""
    now = now_ms() if now is None else now
    params = urllib.parse.parse_qs(query or "", keep_blank_values=True)
    unknown = set(params) - allowed
    if unknown:
        raise SignalError(400, f"unknown parameter(s): {', '.join(sorted(unknown))}")
    pubkey = _signal_pubkey(_one(params, key_field), key_field)
    ts = _signal_ts(_int_param(params, "ts"), now)
    sig = _signal_sig(_one(params, "sig"))
    if not _ed25519_ok(pubkey, sig, signal_auth_bytes(kind_type, pubkey, ts)):
        raise SignalError(401, f"bad signature (must be by '{key_field}' over type, {key_field} and ts)")
    return params, pubkey, ts, sig


def signal_send(data, forward: bool = True) -> tuple:
    try:
        msg = validate_signal_message(data)
        resp = SIGNAL_MAILBOX.send(msg)
        TELEMETRY.inc("signal_sends_ok")
        if forward:
            forward_signal(msg)
        return resp, 200
    except SignalError as e:
        TELEMETRY.inc("signal_sends_rejected")
        TELEMETRY.inc(f"signal_sends_rejected_{e.status}", touch=False)
        return {"status": "ERROR", "message": e.message}, e.status


def signal_poll(query: str, pull: bool = True) -> tuple:
    try:
        params, to, _ts, sig = verify_signal_auth(query, SIGNAL_POLL_TYPE, "to", _SIGNAL_POLL_ARGS)
        since = _int_param(params, "since", required=False) or 0
        wait = _int_param(params, "wait", required=False) or 0
        epoch = _one(params, "epoch", required=False)
        if epoch is not None and not _SIGNAL_EPOCH_RE.fullmatch(epoch):
            raise SignalError(400, "'epoch' must be the 16-hex epoch from an earlier poll/send answer")
        if pull and wait:
            pull_signals(query)          # peers' mailboxes, for callers on other nodes (v8.21.0)
        resp = SIGNAL_MAILBOX.poll(to, sig, since=since, wait=float(wait), epoch=epoch)
        if resp.get("cursor_reset"):
            TELEMETRY.inc("signal_cursor_resets")
        TELEMETRY.inc("signal_polls_ok")
        if resp["count"]:
            TELEMETRY.inc("signal_delivered", resp["count"])
        return resp, 200
    except SignalError as e:
        TELEMETRY.inc("signal_polls_rejected")
        return {"status": "ERROR", "message": e.message}, e.status


def _split_urls(raw: str, schemes: tuple) -> list:
    urls = [u.strip() for u in (raw or "").split(",") if u.strip()]
    bad = [u for u in urls if not u.lower().startswith(schemes) or len(u) > 255 or any(c.isspace() for c in u)]
    if bad:
        raise ValueError(f"bad ICE url(s): {', '.join(bad)}")
    return urls


def turn_rest_credential(secret: str, pubkey: str, ttl: int, now_s: int = None) -> tuple:
    """coturn use-auth-secret / eturnal "secret" scheme (draft-uberti-behave-turn-rest-00):
    username = "<unix expiry>:<pubkey>", credential = base64(HMAC-SHA1(secret, username))."""
    import base64
    now_s = int(time.time()) if now_s is None else now_s
    username = f"{now_s + int(ttl)}:{pubkey}"
    mac = hmac.new(secret.encode("utf-8"), username.encode("utf-8"), hashlib.sha1).digest()
    return username, base64.b64encode(mac).decode("ascii")


def build_ice_config(pubkey: str, env=None) -> dict:
    """ICE servers for a client. The TURN secret never leaves the hub; only a derived, expiring
    credential does. No TURN env -> STUN only."""
    env = os.environ if env is None else env
    try:
        stun = _split_urls(env.get(STUN_URLS_ENV, ""), ("stun:",)) or list(DEFAULT_STUN_URLS)
    except ValueError:
        stun = list(DEFAULT_STUN_URLS)
    servers = [{"urls": stun}]
    resp = {"status": "OK", "ice_servers": servers, "turn": False, "ice_transport_policy": "all"}
    try:
        turn_urls = _split_urls(env.get(TURN_URLS_ENV, ""), ("turn:", "turns:"))
    except ValueError as e:
        resp["warning"] = f"{TURN_URLS_ENV} ignored: {e}"
        return resp
    secret = (env.get(TURN_SECRET_ENV) or "").strip()
    if not turn_urls:
        return resp
    if not secret:
        resp["warning"] = f"{TURN_URLS_ENV} is set but {TURN_SECRET_ENV} is not: TURN disabled"
        return resp
    try:
        ttl = int(env.get(TURN_TTL_ENV, "") or TURN_TTL_DEFAULT)
    except ValueError:
        ttl = TURN_TTL_DEFAULT
    ttl = max(60, min(ttl, 24 * 3600))
    username, credential = turn_rest_credential(secret, pubkey, ttl)
    servers.append({"urls": turn_urls, "username": username, "credential": credential})
    resp.update(turn=True, ttl=ttl, expires_at=int(username.split(":", 1)[0]),
                ice_transport_policy="relay")   # testers can only reach the hub, so relay is the path
    return resp


def signal_ice_config(query: str, reached_host: str = "") -> tuple:
    try:
        _params, pubkey, _ts, sig = verify_signal_auth(query, SIGNAL_ICE_TYPE, "pubkey", _SIGNAL_ICE_ARGS)
        with SIGNAL_MAILBOX.cond:
            SIGNAL_MAILBOX._remember_sig_locked(sig)
        TELEMETRY.inc("signal_ice_config_ok")
        return add_self_hosted_relays(build_ice_config(pubkey), pubkey, query, reached_host), 200
    except SignalError as e:
        TELEMETRY.inc("signal_ice_config_rejected")
        return {"status": "ERROR", "message": e.message}, e.status


# --- Built-in STUN/TURN relay (v8.22.0) -----------------------------------------------------------
# Every node can relay OmniCast media for the mesh: desktops by default, phones only when the Omni Node
# app turns it on (Wi-Fi + charging + cap). ice-config hands out this node's relay plus up to
# RELAY_PEER_MAX peers' relays, each with its own short-lived TURN REST credential. Public STUN is only
# used when no self-hosted STUN is known.

RELAY_ENV = "OMNI_RELAY"                 # on | off | auto (default auto: on for desktop, off on Android)
RELAY_PUBLIC_IP_ENV = "OMNI_RELAY_PUBLIC_IP"
RELAY_PEER_MAX = 4
RELAY_PEER_TIMEOUT_S = 3.0
RELAY = None


def relay_mode_default(env=None) -> bool:
    env = os.environ if env is None else env
    mode = (env.get(RELAY_ENV, "auto") or "auto").strip().lower()
    if mode in ("1", "on", "true", "yes"):
        return True
    if mode in ("0", "off", "false", "no"):
        return False
    return not omni_relay.is_android()


def relay_public_ip():
    manual = os.environ.get(RELAY_PUBLIC_IP_ENV, "").strip()
    if manual:
        return manual
    snap = WAN.snapshot() if WAN else {}
    addr = str(snap.get("public_addr") or "")
    if addr and not addr.startswith("["):
        host = addr.rsplit(":", 1)[0]
        try:
            if ipaddress.ip_address(host).version == 4:
                return host
        except ValueError:
            pass
    return None


def relay_get():
    global RELAY
    if RELAY is None:
        secret = omni_relay.load_or_create_secret(str(Path.home() / ".omni" / "relay_secret"))
        RELAY = omni_relay.Relay(secret, public_ip_fn=relay_public_ip, local_ip_fn=lambda: LOCAL_IP,
                                 log=lambda m: print(m, flush=True))
    return RELAY


def relay_running() -> bool:
    return RELAY is not None and RELAY.running


def relay_set_enabled(on: bool) -> dict:
    r = relay_get()
    if on and not r.running:
        if r.start():
            print(f"[✓] Relay on: STUN + TURN on UDP {r.port}, relayed ports {r.port_range[0]}-{r.port_range[1]}", flush=True)
            threading.Thread(target=relay_upnp_map, name="omni-relay-upnp", daemon=True).start()
        else:
            print(f"[!] Relay could not start: {r.error}", flush=True)
    elif not on and r.running:
        r.stop()
        print("[✓] Relay off", flush=True)
    return relay_status()


def relay_upnp_map():
    """Ask the router to forward UDP <relay port> + the relayed range. Best effort, refreshed hourly."""
    if os.environ.get("OMNI_UPNP", "1").strip() == "0":
        return
    while relay_running():
        r = RELAY
        ports = [r.port] + list(range(r.port_range[0], r.port_range[1] + 1))
        ok = 0
        for p in ports:
            try:
                omni_wan.upnp_map(LOCAL_IP, p, "Omni relay", protocol="UDP", tries=1)
                ok += 1
            except Exception:
                if ok == 0:
                    break          # no router / UPnP off: don't hammer it 40 more times
        r.upnp = f"mapped {ok}/{len(ports)} UDP ports" if ok else "not mapped (forward the UDP ports by hand)"
        for _ in range(3600):
            if not relay_running():
                return
            time.sleep(1)


def relay_status() -> dict:
    r = relay_get()
    snap = r.snapshot()
    pub = relay_public_ip()
    snap["public"] = f"{pub}:{r.port}" if (pub and r.running) else None
    snap["upnp"] = getattr(r, "upnp", "")
    return snap


def relay_config(data) -> tuple:
    """Loopback POST /api/relay/config {enabled?, max_kbps?, max_mb_day?, allow_private?}."""
    if not isinstance(data, dict):
        return {"status": "ERROR", "message": "body must be a JSON object"}, 400
    try:
        kb = data.get("max_kbps")
        mb = data.get("max_mb_day")
        if kb is not None and (isinstance(kb, bool) or not isinstance(kb, int) or not 64 <= kb <= 1_000_000):
            raise ValueError("max_kbps must be an integer 64..1000000")
        if mb is not None and (isinstance(mb, bool) or not isinstance(mb, int) or not 0 <= mb <= 10_000_000):
            raise ValueError("max_mb_day must be an integer 0..10000000 (0 = unlimited)")
        ap = data.get("allow_private")
        if ap is not None and not isinstance(ap, bool):
            raise ValueError("allow_private must be true or false")
        en = data.get("enabled")
        if en is not None and not isinstance(en, bool):
            raise ValueError("enabled must be true or false")
    except ValueError as e:
        return {"status": "ERROR", "message": str(e)}, 400
    relay_get().set_config(max_kbps=kb, max_mb_day=mb, allow_private=ap)
    if en is not None:
        relay_set_enabled(en)
    return dict(relay_status(), status="OK"), 200


def relay_cred_for(pubkey: str) -> dict:
    """Our relay's credential for an app key (used for ourselves and for peers asking on its behalf)."""
    r = RELAY
    username, credential = r.credential(pubkey, 3600)
    return {"port": r.port, "username": username, "credential": credential, "ttl": 3600,
            "public": relay_status()["public"]}


def answer_relay_cred(data) -> tuple:
    """Peer endpoint POST /p2p/relay/cred {"query": <the app's signed ice-config query>}."""
    q = data.get("query") if isinstance(data, dict) else None
    if not isinstance(q, str):
        return {"status": "ERROR", "message": "'query' must be the signed ice-config query string"}, 400
    try:
        _p, pubkey, _ts, _sig = verify_signal_auth(q, SIGNAL_ICE_TYPE, "pubkey", _SIGNAL_ICE_ARGS)
    except SignalError as e:
        return {"status": "ERROR", "message": e.message}, e.status
    if not relay_running():
        return {"status": "ERROR", "message": "relay is off on this node"}, 404
    TELEMETRY.inc("relay_cred_for_peer")
    return dict(relay_cred_for(pubkey), status="OK"), 200


def _url_host(host: str) -> str:
    return f"[{host}]" if ":" in host and not host.startswith("[") else host


def peer_relay_servers(query: str) -> list:
    """Ask up to RELAY_PEER_MAX peers for a TURN credential for this app key, in parallel."""
    out, lock = [], threading.Lock()
    def one(host, port):
        try:
            say_hello(host, port)
            code, resp, _ = _peer_post(host, port, "/p2p/relay/cred", {"query": query}, timeout=RELAY_PEER_TIMEOUT_S)
            if code != 200 or not isinstance(resp.get("port"), int):
                return
            h = _url_host(host)
            entry = [{"urls": [f"stun:{h}:{resp['port']}"]},
                     {"urls": [f"turn:{h}:{resp['port']}?transport=udp"],
                      "username": str(resp["username"]), "credential": str(resp["credential"])}]
            with lock:
                out.append(entry)
            TELEMETRY.inc("relay_peer_cred_ok")
        except Exception:
            TELEMETRY.inc("relay_peer_cred_failed")
    threads = [threading.Thread(target=one, args=hp, daemon=True) for hp in catchup_peers()[:RELAY_PEER_MAX]]
    for t in threads:
        t.start()
    deadline = time.time() + RELAY_PEER_TIMEOUT_S * 2 + 0.5
    for t in threads:
        t.join(max(0.0, deadline - time.time()))
    with lock:
        return list(out)


def add_self_hosted_relays(cfg: dict, pubkey: str, query: str, reached_host: str) -> dict:
    """Prepend this node's STUN/TURN and peers' relays to a build_ice_config() answer."""
    if cfg.get("status") != "OK":
        return cfg
    own, peers = [], []
    if relay_running():
        host = reached_host if reached_host and not _is_loopback(reached_host) else LOCAL_IP
        c = relay_cred_for(pubkey)
        h = _url_host(host)
        own = [{"urls": [f"stun:{h}:{c['port']}"]},
               {"urls": [f"turn:{h}:{c['port']}?transport=udp"], "username": c["username"], "credential": c["credential"]}]
    try:
        peers = [s for entry in peer_relay_servers(query) for s in entry]
    except Exception:
        peers = []
    extra = own + peers
    if not extra:
        cfg["relays"] = 0
        return cfg
    servers = cfg["ice_servers"]
    if not os.environ.get(STUN_URLS_ENV, "").strip() and servers and servers[0].get("urls") == list(DEFAULT_STUN_URLS):
        servers = servers[1:]          # self-hosted STUN known: no public STUN dependency
    cfg["ice_servers"] = extra + servers
    cfg["relays"] = sum(1 for s in extra if "username" in s)
    cfg["turn"] = True
    return cfg


# --- Catch-up sync (v8.8.0): negentropy range-based set reconciliation ---------------------------

def _db_path() -> Path:
    return Path.cwd() / "continuity_events.db"

def reconcile_item_ts(timestamp, ts_ms) -> int:
    """Negentropy timestamp for an event: whole seconds of the signed time (see omni_negentropy)."""
    if ts_ms is not None:
        return max(0, int(ts_ms) // 1000)
    return max(0, int(float(timestamp)))

def load_reconcile_items(db_path: Path = None) -> list:
    """(timestamp_s, 32-byte id) for every signed event whose id is a content hash. The unsigned
    per-node genesis row and malformed ids are left out: they can never verify on another node."""
    db_path = db_path or _db_path()
    if not db_path.exists():
        return []
    conn = sqlite3.connect(str(db_path))
    try:
        rows = conn.execute("SELECT event_id, timestamp, ts_ms FROM events "
                            "WHERE signature IS NOT NULL AND signature != '';").fetchall()
    finally:
        conn.close()
    items = []
    for event_id, timestamp, ts_ms in rows:
        if isinstance(event_id, str) and _EVENT_ID_RE.fullmatch(event_id):
            items.append((reconcile_item_ts(timestamp, ts_ms), bytes.fromhex(event_id[2:])))
    return items

def load_event_envelopes(event_ids, db_path: Path = None) -> list:
    """Stored events as /p2p/sync envelopes (exactly the signed time field), in the order given.
    Served as stored: the RECEIVER re-verifies everything, so nothing here is trusted."""
    db_path = db_path or _db_path()
    wanted = [e for e in event_ids if isinstance(e, str) and _EVENT_ID_RE.fullmatch(e)]
    if not wanted or not db_path.exists():
        return []
    conn = sqlite3.connect(str(db_path))
    found = {}
    try:
        for i in range(0, len(wanted), 500):
            chunk = wanted[i:i + 500]
            q = ("SELECT event_id, action, author_pubkey, previous_hash, timestamp, payload_json, signature, ts_ms "
                 "FROM events WHERE event_id IN (%s);" % ",".join("?" * len(chunk)))
            for row in conn.execute(q, chunk):
                found[row[0]] = row
    finally:
        conn.close()
    out = []
    for e in wanted:
        row = found.get(e)
        if not row or not row[6]:
            continue
        event_id, action, author, prev_hash, timestamp, payload_json, signature, ts_ms = row
        try:
            payload = json.loads(payload_json or "{}")
        except ValueError:
            payload = {}
        time_fields = {"ts": int(ts_ms)} if ts_ms is not None else {"timestamp": timestamp}
        out.append({"event_id": event_id, "action": action, "author_pubkey": author,
                    "previous_hash": prev_hash, **time_fields, "payload": payload, "signature": signature})
    return out

def catchup_peers() -> list:
    """(host, port) pairs to reconcile with: OMNI_SYNC_PEERS plus fresh same-mesh discovery peers."""
    peers = list(STATE.sync_peers)
    now = time.time()
    with STATE.lock:
        found = [(p["ip"], int(p.get("port", P2P_SYNC_PORT))) for p in STATE.active_peers.values()
                 if now - p["last_seen"] < 15.0]
    for host, port, _ in radio_peers_fresh():
        if (host, port) not in peers:
            peers.append((host, port))
    for host, port in found:
        if host in (LOCAL_IP, "127.0.0.1"):
            continue
        if (host, port) not in peers:
            peers.append((host, port))
    if STATE.quiet_mode != "off":
        for host, port in paired_dial_targets():      # v8.24.0: paired devices (signed session)
            if (host, port) not in peers:
                peers.append((host, port))
    for host, port, _ in BLE_MET.dial_targets():      # v8.33.0: nodes met over BLE (verified introduction)
        if (host, port) not in peers:
            peers.append((host, port))
    return peers

def _resolve(host: str) -> set:
    try:
        return {ai[4][0] for ai in socket.getaddrinfo(host, None)}
    except Exception:
        return set()

def catchup_peer_allowed(ip: str) -> bool:
    """Who may call /p2p/reconcile and /p2p/events: loopback, a same-mesh peer this node discovered,
    or a host listed in OMNI_SYNC_PEERS. That is the set relay_event_to_peers already pushes every
    new event to, so catch-up serves nothing to anyone who wouldn't get it from live relay anyway."""
    if _is_loopback(ip):
        return True
    with STATE.lock:
        p = STATE.active_peers.get(ip)
        if p and time.time() - p["last_seen"] < 15.0:
            return True
    for host, _ in STATE.sync_peers:
        if ip == host or ip in _resolve(host):
            return True
    if inbound_peer_fresh(ip):
        return True
    bare = ip.split("%", 1)[0]
    for host, _, _ in radio_peers_fresh():
        if ip == host or bare == host.split("%", 1)[0]:
            return True
    return False

# ---- v8.21.0: internet without Tailscale ----
HELLO_TYPE = "omni.p2p.hello.v1"
INBOUND_PEER_TTL = 600.0
HELLO_WINDOW_MS = 5 * 60 * 1000
DIALBACK_MIN_GAP_S = 30.0

def hello_bytes(node_id: str, mesh: str, ts: int) -> bytes:
    return json.dumps({"type": HELLO_TYPE, "node_id": node_id, "mesh": mesh, "ts": ts},
                      sort_keys=True, separators=(",", ":")).encode("utf-8")

def make_hello() -> dict:
    ts = now_ms()
    sig = STATE.signing_key.sign(hello_bytes(STATE.node_id, STATE.mesh_id, ts)).hex()
    return {"node_id": STATE.node_id, "ts": ts, "sig": sig}

def accept_hello(data, ip: str) -> tuple:
    """Server side of POST /p2p/hello: remember a NAT'd node that dialed in (signed, same mesh, trusted)."""
    if not isinstance(data, dict):
        return {"status": "ERROR", "message": "body must be a JSON object"}, 400
    node_id, ts, sig = str(data.get("node_id", "")), data.get("ts"), str(data.get("sig", ""))
    if not isinstance(ts, int) or isinstance(ts, bool) or abs(now_ms() - ts) > HELLO_WINDOW_MS:
        return {"status": "ERROR", "message": "'ts' missing or outside the 5 minute window"}, 400
    if not _ed25519_ok(node_id, sig, hello_bytes(node_id, STATE.mesh_id, ts)):
        return {"status": "ERROR", "message": "bad hello signature"}, 401
    if not is_trusted(node_id, STATE.trusted_keys):
        return {"status": "ERROR", "message": "node key not on this mesh's allowlist"}, 403
    with STATE.lock:
        if len(STATE.inbound_peers) > 512:
            cutoff = time.time() - INBOUND_PEER_TTL
            STATE.inbound_peers = {k: v for k, v in STATE.inbound_peers.items() if v["last_seen"] > cutoff}
        is_new = ip not in STATE.inbound_peers
        STATE.inbound_peers[ip] = {"node_id": node_id, "last_seen": time.time()}
    if is_new:
        TELEMETRY.inc("inbound_peer_new")
        print(f"[✓] Inbound peer (dialed in over the internet/LAN): {ip} ({node_id[:8]})", flush=True)
    return {"status": "OK", "seen_ip": ip, "node_id": STATE.node_id, "version": VERSION}, 200

def inbound_peer_fresh(ip: str) -> bool:
    with STATE.lock:
        p = STATE.inbound_peers.get(ip)
        return bool(p and time.time() - p["last_seen"] < INBOUND_PEER_TTL)

def say_hello(host: str, port: int) -> dict:
    """Client side: introduce ourselves so a peer that can't dial us back still serves catch-up."""
    code, resp, _ = _peer_post(host, port, "/p2p/hello", make_hello(), timeout=6.0)
    return resp if code == 200 else {}

def request_dialback(host: str, port: int, my_port: int) -> dict:
    """Ask a peer to open TCP back to our public address (WanProbe). Old peers answer 404 -> {}."""
    say_hello(host, port)
    code, resp, _ = _peer_post(host, port, "/p2p/dialback", {"port": int(my_port)}, timeout=8.0)
    return resp if code == 200 else {}

def answer_dialback(data, ip: str) -> tuple:
    try:
        port = int((data or {}).get("port", P2P_SYNC_PORT))
    except (TypeError, ValueError):
        return {"status": "ERROR", "message": "port must be a number"}, 400
    if not 0 < port < 65536:
        return {"status": "ERROR", "message": "port out of range"}, 400
    now = time.time()
    with STATE.lock:
        if len(STATE.dialback_last) > 4096:
            STATE.dialback_last = {k: t for k, t in STATE.dialback_last.items() if now - t < DIALBACK_MIN_GAP_S}
        if now - STATE.dialback_last.get((ip, port), 0) < DIALBACK_MIN_GAP_S:
            return {"status": "ERROR", "message": "one dial-back per address per 30 s"}, 429
        STATE.dialback_last[(ip, port)] = now
    return omni_wan.dialback_check(ip.split("%", 1)[0], port), 200

def signal_peers() -> list:
    """Peers we can dial to forward / pull signaling (same set as catch-up), capped."""
    return catchup_peers()[:8]

def forward_signal(msg: dict):
    """Best effort: copy a signed signaling message to every reachable peer (one hop)."""
    body = {k: msg[k] for k in ("to", "from", "call_id", "kind", "payload", "ts", "sig")}
    def one(host, port):
        try:
            code, _, _ = _peer_post(host, port, "/p2p/signal/send", body, timeout=5.0)
            TELEMETRY.inc("signal_forward_ok" if code == 200 else "signal_forward_refused")
        except Exception:
            TELEMETRY.inc("signal_forward_failed")
    for host, port in signal_peers():
        threading.Thread(target=one, args=(host, port), daemon=True).start()

def pull_signals(query: str):
    """While an app long-polls here, run the same signed poll on each peer and queue what comes back."""
    params = urllib.parse.parse_qs(query or "", keep_blank_values=True)
    params.pop("since", None)
    params.pop("epoch", None)
    fwd = urllib.parse.urlencode({k: v[0] for k, v in params.items()})
    def one(host, port):
        try:
            say_hello(host, port)
            code, resp, _ = _peer_post(host, port, "/p2p/signal/poll", {"query": fwd}, timeout=SIGNAL_MAX_LONG_POLL_S + 5)
            if code != 200:
                return
            for m in resp.get("messages", []):
                try:
                    msg = validate_signal_message({k: m.get(k) for k in SIGNAL_SEND_FIELDS})
                    SIGNAL_MAILBOX.send(msg)
                    TELEMETRY.inc("signal_pulled")
                except SignalError:
                    pass      # duplicate (409) or expired: already have it / too late
        except Exception:
            TELEMETRY.inc("signal_pull_failed")
    for host, port in signal_peers():
        threading.Thread(target=one, args=(host, port), daemon=True).start()

def _raw_post(host: str, port: int, path: str, body: bytes, headers: dict, timeout: float) -> tuple:
    """(status, raw body). HTTP errors are answers; a refused, reset or silently closed connection raises."""
    h = {"Content-Type": "application/json", **headers}
    req = urllib.request.Request(peer_url(host, port, path), data=body, method="POST", headers=h)
    try:
        with _PEER_OPENER.open(req, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def _raw_get(host: str, port: int, path: str, headers: dict, timeout: float) -> tuple:
    """GET from a peer without using the process or system HTTP proxy."""
    req = urllib.request.Request(peer_url(host, port, path), method="GET", headers=headers)
    try:
        with _PEER_OPENER.open(req, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()

def _json_or_empty(raw: bytes) -> dict:
    try:
        v = json.loads(raw) if raw else {}
        return v if isinstance(v, dict) else {}
    except ValueError:
        return {}

def _peer_post(host: str, port: int, path: str, obj: dict, timeout: float = 10.0) -> tuple:
    body = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    code, raw = peer_request(host, port, path, body, timeout=timeout)
    return code, _json_or_empty(raw), len(body) + len(raw)


# ---- v8.24.0: quiet mesh (pairing, private beacons, stealth :5005). Crypto lives in omni_quiet_mesh.py ----
PAIRED_LIVE_TTL = 90.0          # a paired device counts as connected this long after its last good contact
CLIENT_RETRY_S = 30.0           # after a failed handshake, don't try that address again for this long
PAIR_ACCEPT_BUDGET_S = 28.0     # v8.33.5: no new address after this long in pair_accept (app waits 45 s)
PAIR_SEEK_S = 15.0              # accept-by-code waits this long to hear a "pairing open" beacon
PAIR_BODY_MAX = 8 * 1024


class PeerUnavailable(OSError):
    pass


class PairWrongCode(Exception):
    def __init__(self, attempts_left=None):
        super().__init__("wrong code")
        self.attempts_left = attempts_left


class PairLocked(Exception):
    pass


def quiet_active() -> bool:
    """Quiet once paired (auto), always (on), never (off)."""
    mode = STATE.quiet_mode
    return mode == "on" or (mode == "auto" and len(STATE.paired) > 0)

def pair_offer_active() -> bool:
    o = STATE.pair_offer
    return o is not None and o.active() and STATE.quiet_mode != "off"

def quiet_status() -> dict:
    o = STATE.pair_offer
    return {"mode": STATE.quiet_mode, "active": quiet_active(), "paired": len(STATE.paired),
            "online": len(paired_live_peers()), "offer_open": pair_offer_active(),
            "offer_expires_in": o.expires_in() if o is not None and pair_offer_active() else 0,
            "counts": _quiet_counts()}

def _quiet_counts() -> dict:
    counts, _ = TELEMETRY.snapshot()
    keys = ("quiet_beacons_sent", "quiet_beacons_matched", "quiet_beacons_unmatched", "beacons_ignored_quiet",
            "p2p_quiet_dropped", "p2p_rate_limited", "p2p_auth_ok", "p2p_auth_failed", "p2p_session_requests",
            "pair_wrong_code", "pair_open_beacons_sent")
    out = {k: counts.get(k, 0) for k in keys}
    now = time.time()
    with STATE.p2p_gate.lock:
        out["blocked_ips"] = sum(1 for t in STATE.p2p_gate.blocked.values() if t > now)
    return out

def _sign(data: bytes) -> str:
    return STATE.signing_key.sign(data).hex()

def _bare(ip: str) -> str:
    ip = str(ip or "").split("%", 1)[0]
    return ip[7:] if ip.startswith("::ffff:") else ip

def is_self_addr(host: str, port: int) -> bool:
    return int(port) == P2P_SYNC_PORT and _bare(host) in ("127.0.0.1", "::1", "localhost", LOCAL_IP)

def paired_live_peers() -> list:
    now = time.time()
    with STATE.lock:
        return [(v["host"], v["port"]) for v in STATE.paired_live.values() if now - v["last_seen"] < PAIRED_LIVE_TTL]

def mark_paired_live(pubkey: str, host: str, port: int):
    with STATE.lock:
        old = STATE.paired_live.get(pubkey)
        is_new = old is None or time.time() - old["last_seen"] >= PAIRED_LIVE_TTL
        STATE.paired_live[pubkey] = {"host": host, "port": int(port), "last_seen": time.time()}
    STATE.paired.touch(pubkey, host, port)
    if is_new:
        TELEMETRY.inc("paired_peer_connected")
        STATE.catchup_wake.set()

def paired_dial_targets() -> list:
    """Addresses to try for paired devices: where they were last seen live, else their last known address."""
    out = list(paired_live_peers())
    for e in STATE.paired.entries():
        if e["host"] and (e["host"], e["port"]) not in out and not is_self_addr(e["host"], e["port"]):
            out.append((e["host"], e["port"]))
    return out

def _paired_for_addr(host: str, port: int):
    for e in STATE.paired.entries():
        if e["host"] == host and e["port"] == int(port):
            return e
    with STATE.lock:
        live = {pk: v for pk, v in STATE.paired_live.items()}
    for pk, v in live.items():
        if v["host"] == host and v["port"] == int(port):
            return STATE.paired.get(pk)
    return None

def on_paired(pubkey: str, name: str):
    if STATE.trusted_keys is not None:
        STATE.trusted_keys.add(pubkey)
    TELEMETRY.inc("pairings_made")
    print(f"[✓] Paired with {name} (·{pubkey[:4]}). Quiet mode: {'on' if quiet_active() else 'off'}", flush=True)
    STATE.catchup_wake.set()

def unpair(pubkey: str) -> bool:
    if not STATE.paired.remove(pubkey):
        return False
    if STATE.trusted_keys is not None and (STATE.file_trusted_keys is None or pubkey not in STATE.file_trusted_keys) \
            and pubkey != STATE.node_id:
        STATE.trusted_keys.discard(pubkey)
    with STATE.lock:
        STATE.paired_live.pop(pubkey, None)
        STATE.sessions_srv = {k: v for k, v in STATE.sessions_srv.items() if v["peer"] != pubkey}
        STATE.sessions_cli = {k: v for k, v in STATE.sessions_cli.items() if v["peer"] != pubkey}
    TELEMETRY.inc("pairings_removed")
    return True


# -- beacons in

def handle_quiet_beacon(packet: bytes, ip: str):
    """A 48-byte quiet beacon. Returns the paired entry it matched, or None (strangers' and our own)."""
    if not quiet_active():
        return None
    nonce = bytes(packet[:qm.NONCE_LEN])
    if nonce in STATE.own_beacon_nonces:
        return None
    with STATE.lock:
        if nonce in STATE.beacon_nonces_seen:
            return None
        STATE.beacon_nonces_seen[nonce] = time.time()
        while len(STATE.beacon_nonces_seen) > 4096:
            STATE.beacon_nonces_seen.popitem(last=False)
    entry = qm.match_beacon(packet, STATE.paired.entries())
    if entry is None:
        TELEMETRY.inc("quiet_beacons_unmatched")
        return None
    TELEMETRY.inc("quiet_beacons_matched")
    pk, port = entry["pubkey"], entry["port"]
    with STATE.lock:
        live = STATE.paired_live.get(pk)
        fresh = live and live["host"] == ip and time.time() - live["last_seen"] < PAIRED_LIVE_TTL
        if fresh:
            live["last_seen"] = time.time()
    if not fresh:
        # Only an authenticated handshake makes it a live peer: a replayed beacon gets nobody in.
        threading.Thread(target=_connect_paired, args=(ip, port), daemon=True).start()
    return entry

def _connect_paired(host: str, port: int):
    try:
        client_session(host, port, force=True)
    except Exception:
        TELEMETRY.inc("paired_connect_failed")

def note_pair_open(msg: dict, ip: str):
    try:
        port = int(msg.get("port", P2P_SYNC_PORT))
    except (TypeError, ValueError):
        return
    if not 0 < port < 65536 or is_self_addr(ip, port):
        return
    with STATE.lock:
        if len(STATE.pair_open_seen) > 256:
            STATE.pair_open_seen.clear()
        STATE.pair_open_seen[ip] = (port, time.time())


# -- client side: our signed session at a peer

def client_session(host: str, port: int, force: bool = False) -> dict:
    key = (host, int(port))
    now = time.time()
    with STATE.lock:
        s = STATE.sessions_cli.get(key)
        if s and s["exp"] > now:
            return s
        if not force and STATE.cli_backoff.get(key, 0) > now:
            raise PeerUnavailable(f"{host}:{port}: waiting before trying again")
    try:
        s = _client_handshake(host, int(port))
    except Exception as e:
        with STATE.lock:
            STATE.cli_backoff[key] = time.time() + CLIENT_RETRY_S
        TELEMETRY.inc("p2p_auth_client_failed")
        raise PeerUnavailable(f"{host}:{port}: no signed session ({type(e).__name__})")
    with STATE.lock:
        STATE.sessions_cli[key] = s
        STATE.cli_backoff.pop(key, None)
    if s.get("paired"):
        mark_paired_live(s["peer"], host, port)
    return s

def _client_handshake(host: str, port: int) -> dict:
    entries = STATE.paired.entries()
    known = _paired_for_addr(host, port)
    allowlist = STATE.file_trusted_keys is not None and known is None
    if not entries and not allowlist:
        raise PeerUnavailable("no paired or allowlisted key to sign in with")
    nc = secrets.token_bytes(16)
    esk, ec = qm.x25519_pair()
    ts = now_ms()
    hello = {"nc": qm.b64u(nc), "ec": qm.b64u(ec), "ts": ts}
    if allowlist:   # OMNI_TRUSTED_KEYS_FILE peers: a signed hello (this shows our pubkey to that host)
        hello.update(pk=STATE.node_id, sig=_sign(qm.auth_sig_bytes("hello", qm._sha(nc, ec, ts))))
    if entries:     # paired: MACs only, nothing that names us
        hello["m"] = qm.hello_macs([known] if known else entries, nc, ec, ts)
    code, raw = _raw_post(host, port, "/p2p/auth", json.dumps(hello).encode("utf-8"), {}, timeout=6.0)
    r1 = _json_or_empty(raw)
    if code != 200:
        raise PeerUnavailable(f"/p2p/auth answered {code}")
    sid, ns, es = str(r1.get("sid", "")), qm.unb64u(r1.get("ns", ""), 16), qm.unb64u(r1.get("es", ""), 32)
    th = qm.auth_transcript(nc, ec, ts, ns, es, sid)
    entry = None
    if r1.get("m"):
        m = qm.unb64u(r1["m"], 32)
        for e in ([known] if known else entries):
            if qm.eq(qm.auth_server_mac(qm.auth_key(e["mesh_key"]), th), m):
                entry = e
                break
        if entry is None:
            raise PeerUnavailable("server didn't prove a paired key")
    code, raw = _raw_post(host, port, "/p2p/auth", json.dumps(
        {"sid": sid, "sig": _sign(qm.auth_sig_bytes("client", th))}).encode("utf-8"), {}, timeout=6.0)
    r2 = _json_or_empty(raw)
    if code != 200:
        raise PeerUnavailable(f"/p2p/auth step 2 answered {code}")
    server_pk = entry["pubkey"] if entry else str(r2.get("pk", ""))
    if entry is None and not (STATE.file_trusted_keys is not None and server_pk in STATE.file_trusted_keys):
        raise PeerUnavailable("server key is not on our allowlist")
    if not qm.ed25519_verify(server_pk, str(r2.get("sig", "")), qm.auth_sig_bytes("server", th)):
        raise PeerUnavailable("bad server proof")
    dh = qm.x25519_shared(esk, es)
    sk = qm.session_key(entry["mesh_key"] if entry else b"", dh, th)
    ttl = min(float(r2.get("ttl") or qm.SESSION_TTL_S), qm.SESSION_TTL_S)
    return {"sid": sid, "sk": sk, "ctr": 0, "exp": time.time() + ttl - 30.0, "peer": server_pk,
            "paired": entry is not None, "lock": threading.Lock()}

def peer_request(host: str, port: int, path: str, body: bytes, timeout: float = 10.0) -> tuple:
    """POST to a peer's :5005. Quiet mode: inside our signed session (one fresh handshake if the peer
    dropped it). Otherwise the pre-8.24 request with the mesh header. Returns (status, raw body)."""
    if not quiet_active():
        return _raw_post(host, port, path, body, {MESH_HEADER: STATE.mesh_id}, timeout)
    for attempt in (0, 1):
        s = client_session(host, port, force=attempt == 1)
        with s["lock"]:
            s["ctr"] += 1
            ctr = s["ctr"]
        hdr = qm.session_header(s["sk"], s["sid"], ctr, "POST", path, body)
        try:
            code, raw = _raw_post(host, port, path, body, {qm.SESSION_HEADER: hdr}, timeout)
            if s.get("paired"):
                with STATE.lock:
                    live = STATE.paired_live.get(s["peer"])
                    if live:
                        live["last_seen"] = time.time()
            return code, raw
        except (urllib.error.URLError, OSError, http.client.HTTPException):
            with STATE.lock:
                if STATE.sessions_cli.get((host, int(port))) is s:
                    STATE.sessions_cli.pop((host, int(port)), None)
            if attempt == 1:
                raise
    raise PeerUnavailable("unreachable")


# Peer asset reads use the same mesh header or signed quiet-mesh session as POSTs.
def peer_get(host: str, port: int, path: str, timeout: float = 10.0) -> tuple:
    """GET from a peer, using the mesh header or a signed quiet-mesh session."""
    if not quiet_active():
        return _raw_get(host, port, path, {MESH_HEADER: STATE.mesh_id}, timeout)
    for attempt in (0, 1):
        s = client_session(host, port, force=attempt == 1)
        with s["lock"]:
            s["ctr"] += 1
            ctr = s["ctr"]
        hdr = qm.session_header(s["sk"], s["sid"], ctr, "GET", path, b"")
        try:
            code, raw = _raw_get(host, port, path, {qm.SESSION_HEADER: hdr}, timeout)
            if s.get("paired"):
                with STATE.lock:
                    live = STATE.paired_live.get(s["peer"])
                    if live:
                        live["last_seen"] = time.time()
            return code, raw
        except (urllib.error.URLError, OSError, http.client.HTTPException):
            with STATE.lock:
                if STATE.sessions_cli.get((host, int(port))) is s:
                    STATE.sessions_cli.pop((host, int(port)), None)
            if attempt == 1:
                raise
    raise PeerUnavailable("unreachable")


# -- server side: /p2p/auth and session checks

def _prune_auth_state(now: float):
    STATE.handshakes = {k: v for k, v in STATE.handshakes.items() if v["exp"] > now}
    STATE.sessions_srv = {k: v for k, v in STATE.sessions_srv.items() if v["exp"] > now}
    if len(STATE.auth_nonces) > 8192:
        cutoff = now - qm.AUTH_TS_WINDOW_MS / 1000.0 * 2
        STATE.auth_nonces = {k: t for k, t in STATE.auth_nonces.items() if t > cutoff}

def answer_auth(data, ip: str):
    """Server side of POST /p2p/auth. Returns the JSON answer, or None: the caller then closes the
    connection without a byte (and counts a failure for that IP)."""
    if not isinstance(data, dict):
        return None
    now = time.time()
    try:
        if "sid" in data and "nc" not in data:
            sid = str(data.get("sid", ""))
            with STATE.lock:
                hs = STATE.handshakes.pop(sid, None)
            if hs is None or hs["exp"] < now or hs["ip"] != ip:
                return None
            if not qm.ed25519_verify(hs["peer"], str(data.get("sig", "")), qm.auth_sig_bytes("client", hs["th"])):
                return None
            sk = qm.session_key(hs["mk"] or b"", hs["dh"], hs["th"])
            with STATE.lock:
                _prune_auth_state(now)
                if len(STATE.sessions_srv) > 1024:
                    return None
                STATE.sessions_srv[sid] = {"peer": hs["peer"], "sk": sk, "ip": ip, "exp": now + qm.SESSION_TTL_S,
                                           "ctrs": set(), "max": 0, "paired": hs["mk"] is not None}
            if hs["mk"] is not None:
                e = STATE.paired.get(hs["peer"])
                if e:
                    mark_paired_live(hs["peer"], ip, e["port"])
            TELEMETRY.inc("p2p_auth_ok")
            return {"status": "OK", "pk": STATE.node_id, "sig": _sign(qm.auth_sig_bytes("server", hs["th"])),
                    "ttl": int(qm.SESSION_TTL_S)}
        nc, ec = qm.unb64u(data.get("nc", ""), 16), qm.unb64u(data.get("ec", ""), 32)
        ts = data.get("ts")
        if not isinstance(ts, int) or isinstance(ts, bool) or abs(now_ms() - ts) > qm.AUTH_TS_WINDOW_MS:
            return None
        with STATE.lock:
            if nc in STATE.auth_nonces:
                return None
            STATE.auth_nonces[nc] = now
        peer, mk, ak = None, None, None
        macs = data.get("m")
        if isinstance(macs, list) and 0 < len(macs) <= qm.MAX_PAIRED and len(macs) % qm.MAC_SLOTS == 0:
            got = [qm.unb64u(m, 32) for m in macs if isinstance(m, str)]
            for e in STATE.paired.entries():
                k = qm.auth_key(e["mesh_key"])
                want = qm.auth_hello_mac(k, nc, ec, ts)
                if any(qm.eq(want, g) for g in got):
                    peer, mk, ak = e["pubkey"], e["mesh_key"], k
                    break
        if peer is None and data.get("pk") and STATE.file_trusted_keys is not None:
            pk = str(data.get("pk"))
            if pk in STATE.file_trusted_keys and qm.ed25519_verify(
                    pk, str(data.get("sig", "")), qm.auth_sig_bytes("hello", qm._sha(nc, ec, ts))):
                peer = pk
        if peer is None or peer == STATE.node_id:
            return None
        ns, sid = secrets.token_bytes(16), secrets.token_hex(16)
        esk, es = qm.x25519_pair()
        th = qm.auth_transcript(nc, ec, ts, ns, es, sid)
        dh = qm.x25519_shared(esk, ec)
        with STATE.lock:
            _prune_auth_state(now)
            if len(STATE.handshakes) > 256:
                return None
            STATE.handshakes[sid] = {"peer": peer, "mk": mk, "th": th, "dh": dh, "ip": ip,
                                     "exp": now + qm.HANDSHAKE_TTL_S}
        out = {"status": "OK", "sid": sid, "ns": qm.b64u(ns), "es": qm.b64u(es)}
        if ak is not None:
            out["m"] = qm.b64u(qm.auth_server_mac(ak, th))
        return out
    except (ValueError, TypeError):
        return None

def verify_session(header_value, ip: str, method: str, path: str, body: bytes):
    """The session a request's X-Omni-Session header proves, or None."""
    parsed = qm.parse_session_header(header_value)
    if parsed is None:
        return None
    sid, ctr, mac = parsed
    with STATE.lock:
        s = STATE.sessions_srv.get(sid)
        if s is None or s["exp"] < time.time() or s["ip"] != ip:
            return None
        if ctr <= 0 or ctr in s["ctrs"] or ctr < s["max"] - 512:
            return None
        if not hmac.compare_digest(qm.request_mac(s["sk"], sid, ctr, method, path, body), mac):
            return None
        s["ctrs"].add(ctr)
        s["max"] = max(s["max"], ctr)
        if len(s["ctrs"]) > 1024:
            s["ctrs"] = {c for c in s["ctrs"] if c >= s["max"] - 512}
        peer = s["peer"]
        if s["paired"] and peer in STATE.paired_live:
            STATE.paired_live[peer]["last_seen"] = time.time()
    return {"peer": peer, "sid": sid}


# -- pairing: offer (loopback API) and exchange (:5005 while an offer is open)

def pair_offer_create(data) -> tuple:
    if STATE.quiet_mode == "off":
        return {"status": "ERROR", "message": f"Pairing is off on this node ({qm.MODE_ENV}=off)"}, 409
    ttl = qm.OFFER_TTL_DEFAULT
    if isinstance(data, dict) and data.get("ttl_s") is not None:
        try:
            ttl = int(data["ttl_s"])
        except (TypeError, ValueError):
            return {"status": "ERROR", "message": "ttl_s must be a number of seconds"}, 400
        ttl = max(qm.OFFER_TTL_MIN, min(qm.OFFER_TTL_MAX, ttl))
    offer = qm.PairOffer(ttl)
    STATE.pair_offer = offer            # one offer at a time: a new one replaces the old
    addrs = offer_addresses(get_local_ip(), qm.private_addresses, tailscale_ip(), P2P_SYNC_PORT)
    # v8.37.0 invitation v2: the QR carries a one-time offer secret, never the mesh key.
    payload = qm.offer_payload(STATE.node_id, offer.qr_secret, offer.code, addrs, qm.node_name())
    offer.payload, offer.addrs = payload, addrs
    TELEMETRY.inc("pair_offers")
    return pair_offer_view(), 200

def offer_addresses(fresh_ip: str, private_addresses, ts_ip, port: int) -> list:
    """host:port list for the QR. v8.33.5: the address is read now, not at start (a phone that was on
    mobile data when the node started, or rejoined Wi-Fi since, put a dead IP in the code), and the
    default-route address (the Wi-Fi one while Wi-Fi is up) goes first."""
    ips = []
    for ip in [fresh_ip] + list(private_addresses(fresh_ip)):
        if qm.is_private_v4(ip) and ip not in ips:
            ips.append(ip)
    if ts_ip and ts_ip not in ips:
        ips.append(ts_ip)
    if not ips and fresh_ip and fresh_ip != "127.0.0.1":
        ips.append(fresh_ip)
    return [f"{ip}:{port}" for ip in ips]

def pair_offer_view() -> dict:
    o = STATE.pair_offer
    if o is None or not o.active():
        why = "none"
        if o is not None:
            why = "paired" if o.used_by else ("locked" if o.locked else "expired")
        return {"status": "OK", "active": False, "ended": why}
    return {"status": "OK", "active": True, "code": o.code, "payload": getattr(o, "payload", ""),
            "addresses": getattr(o, "addrs", []), "expires_in": o.expires_in(), "attempts_left": o.attempts_left(),
            "port": P2P_SYNC_PORT}

def pair_offer_cancel() -> tuple:
    STATE.pair_offer = None
    return {"status": "OK", "active": False}, 200

def answer_pair(data, ip: str) -> tuple:
    """Server side of POST /p2p/pair (only reachable while an offer is open)."""
    offer = STATE.pair_offer
    if offer is None or not offer.active():
        return {"status": "ERROR", "message": "no pairing offer is open"}, 410
    if not isinstance(data, dict):
        return {"status": "ERROR", "message": "body must be a JSON object"}, 400
    now = time.time()
    try:
        if data.get("step") == 1:
            mode = data.get("mode")
            if mode not in qm.PAIR_MODES:
                return {"status": "ERROR", "message": "mode must be code, qr or qr2"}, 400
            eb, nb = qm.unb64u(data.get("eb", ""), 32), qm.unb64u(data.get("nb", ""), 16)
            esk, ea = qm.x25519_pair()
            na, sid = secrets.token_bytes(16), secrets.token_hex(16)
            with offer.lock:
                offer.sessions = {k: v for k, v in offer.sessions.items() if v["exp"] > now}
                if len(offer.sessions) >= qm.PAIR_MAX_SESSIONS:
                    return {"status": "ERROR", "message": "too many pairing attempts at once"}, 429
                offer.sessions[sid] = {"mode": mode, "eb": eb, "nb": nb, "esk": esk, "ea": ea, "na": na,
                                       "ip": ip, "exp": now + 60.0}
            return {"status": "OK", "sid": sid, "ea": qm.b64u(ea), "na": qm.b64u(na), "salt": qm.b64u(offer.salt),
                    "iters": qm.PBKDF2_ITERS}, 200
        if data.get("step") != 2:
            return {"status": "ERROR", "message": "step must be 1 or 2"}, 400
        sid = str(data.get("sid", ""))
        with offer.lock:
            ps = offer.sessions.pop(sid, None)
        if ps is None or ps["exp"] < now or ps["ip"] != ip:
            return {"status": "ERROR", "message": "pairing session expired; start again"}, 400
        th = qm.pair_transcript(ps["mode"], ps["eb"], ps["nb"], ps["ea"], ps["na"], offer.salt, sid)
        dh = qm.x25519_shared(ps["esk"], ps["eb"])
        k_mac, k_enc = qm.pair_keys(offer.secret(ps["mode"]), dh, th)
        pk, name = str(data.get("pk", "")), qm.clean_name(data.get("name"))
        port = int(data.get("port") or P2P_SYNC_PORT)
        if not 0 < port < 65536:
            return {"status": "ERROR", "message": "bad port"}, 400
        if not qm.eq(qm.pair_mac(k_mac, "B", th, pk, port, name), qm.unb64u(data.get("mac", ""), 32)):
            with offer.lock:
                offer.attempts += 1
                if offer.attempts >= qm.PAIR_MAX_ATTEMPTS:
                    offer.locked = True
            STATE.p2p_gate.fail(ip)
            TELEMETRY.inc("pair_wrong_code")
            if offer.locked:
                print("[!] Pairing offer locked after too many wrong codes. Make a new one.", flush=True)
                return {"status": "ERROR", "message": "too many wrong codes; make a new code", "locked": True}, 410
            return {"status": "ERROR", "message": "wrong code", "attempts_left": offer.attempts_left()}, 403
        if not qm.is_pubkey(pk) or pk == STATE.node_id or \
                not qm.ed25519_verify(pk, str(data.get("sig", "")), qm.pair_sig_bytes("B", th, pk)):
            return {"status": "ERROR", "message": "bad device signature"}, 400
        with offer.lock:
            if not offer.active():
                return {"status": "ERROR", "message": "this offer was just used or ended"}, 410
            offer.used_by = pk
        STATE.paired.add(pk, offer.mesh_key, name, _bare(ip), port)
        on_paired(pk, name)
        my_name = qm.node_name()
        return {"status": "OK", "pk": STATE.node_id, "port": P2P_SYNC_PORT, "name": my_name,
                "sig": _sign(qm.pair_sig_bytes("A", th, STATE.node_id)),
                "mac": qm.b64u(qm.pair_mac(k_mac, "A", th, STATE.node_id, P2P_SYNC_PORT, my_name)),
                "box": qm.seal(k_enc, offer.mesh_key, th)}, 200
    except (ValueError, TypeError) as e:
        return {"status": "ERROR", "message": f"bad pairing message: {e}"}, 400

def _pair_exchange(host: str, port: int, mode: str, code: str, qr: dict = None) -> dict:
    """Client side of /p2p/pair. Returns the stored entry. Raises PairWrongCode / PairLocked / OSError."""
    esk, eb = qm.x25519_pair()
    nb = secrets.token_bytes(16)
    c1, raw = _raw_post(host, port, "/p2p/pair", json.dumps(
        {"step": 1, "mode": mode, "eb": qm.b64u(eb), "nb": qm.b64u(nb)}).encode("utf-8"), {}, timeout=10.0)
    r1 = _json_or_empty(raw)
    if c1 != 200:
        raise OSError(f"{host}:{port} has no open pairing offer ({c1})")
    sid = str(r1.get("sid", ""))
    ea, na, salt = qm.unb64u(r1.get("ea", ""), 32), qm.unb64u(r1.get("na", ""), 16), qm.unb64u(r1.get("salt", ""), 16)
    iters = int(r1.get("iters") or 0)
    if not 50_000 <= iters <= 2_000_000:
        raise OSError("the other device asked for an unsafe key setting")
    th = qm.pair_transcript(mode, eb, nb, ea, na, salt, sid)
    secret = qm.pair_secret(mode, salt, code, qr.get("mesh_key") if qr else None, iters,
                            offer_secret=qr.get("offer_secret") if qr else None)
    k_mac, k_enc = qm.pair_keys(secret, qm.x25519_shared(esk, ea), th)
    name = qm.node_name()
    c2, raw = _raw_post(host, port, "/p2p/pair", json.dumps(
        {"step": 2, "sid": sid, "pk": STATE.node_id, "port": P2P_SYNC_PORT, "name": name,
         "sig": _sign(qm.pair_sig_bytes("B", th, STATE.node_id)),
         "mac": qm.b64u(qm.pair_mac(k_mac, "B", th, STATE.node_id, P2P_SYNC_PORT, name))}).encode("utf-8"),
        {}, timeout=15.0)
    r2 = _json_or_empty(raw)
    if c2 == 403:
        raise PairWrongCode(r2.get("attempts_left"))
    if c2 == 410:
        raise PairLocked() if r2.get("locked") else OSError("that offer ended")
    if c2 != 200:
        raise OSError(f"pairing answered {c2}: {str(r2.get('message', ''))[:80]}")
    pk, their_port, their_name = str(r2.get("pk", "")), int(r2.get("port") or 0), qm.clean_name(r2.get("name"))
    if not qm.is_pubkey(pk) or not 0 < their_port < 65536:
        raise OSError("bad answer from the other device")
    if not qm.eq(qm.pair_mac(k_mac, "A", th, pk, their_port, their_name), qm.unb64u(r2.get("mac", ""), 32)):
        raise OSError("the other device couldn't prove it knows the code")
    if not qm.ed25519_verify(pk, str(r2.get("sig", "")), qm.pair_sig_bytes("A", th, pk)):
        raise OSError("bad signature from the other device")
    if qr and pk != qr["pubkey"]:
        raise OSError("the device that answered isn't the one in the QR code")
    mk = qm.unseal(k_enc, str(r2.get("box", "")), th)
    # v1 QR: the sealed key must equal the one the QR carried. v2 QR / code: the sealed box is the only
    # place the mesh key exists, authenticated by K (offer secret or code + X25519) and A's signature.
    if len(mk) != 32 or (qr and qr.get("mesh_key") is not None and mk != qr["mesh_key"]):
        raise OSError("bad mesh key from the other device")
    entry = STATE.paired.add(pk, mk, their_name, host, their_port)
    on_paired(pk, their_name)
    return entry

def _pair_targets_heard(wait_s: float) -> list:
    deadline = time.time() + wait_s
    while True:
        now = time.time()
        with STATE.lock:
            heard = sorted(((t, ip, port) for ip, (port, t) in STATE.pair_open_seen.items() if now - t < 10.0),
                           reverse=True)
        if heard or now >= deadline:
            return [(ip, port) for _, ip, port in heard]
        time.sleep(0.5)

def pair_accept(data) -> tuple:
    t0 = time.time()
    if STATE.quiet_mode == "off":
        return {"status": "ERROR", "message": f"Pairing is off on this node ({qm.MODE_ENV}=off)"}, 409
    if not isinstance(data, dict):
        return {"status": "ERROR", "message": "body must be a JSON object"}, 400
    targets = []
    if data.get("host"):
        host, port = qm.split_hostport(str(data["host"]), int(data.get("port") or 5005))
        if not host:
            return {"status": "ERROR", "message": "that address doesn't look right"}, 400
        targets = [(host, port)]
    qr = None
    try:
        if data.get("payload"):
            qr = qm.parse_payload(data["payload"])
            mode, code = qr["mode"], qr["code"]          # "qr2" for v2 invitations, "qr" for v1
            # v8.33.5: devices heard on this LAN first (their beacon came from a working address), then
            # the QR's. _pair_exchange still checks the answer is the QR's device.
            targets = targets or pair_target_order(_pair_targets_heard(0), qr["addrs"])
        else:
            mode, code = "code", qm.normalize_code(data.get("code"))
    except ValueError as e:
        return {"status": "ERROR", "message": str(e)}, 400
    if not targets:
        targets = _pair_targets_heard(PAIR_SEEK_S)
    if not targets:
        return {"status": "ERROR", "message": "No device nearby is showing a pairing code. Check both are on "
                                              "the same Wi-Fi, or type the other device's address."}, 404
    last, errs = "couldn't reach the other device", []
    deadline = t0 + PAIR_ACCEPT_BUDGET_S
    for host, port in targets[:6]:
        if errs and time.time() >= deadline:
            break                       # the app gives up at 45 s: answer before it does
        try:
            entry = _pair_exchange(host, port, mode, code, qr)
            return {"status": "OK", "peer": qm.public_view(entry, online=False)}, 200
        except PairWrongCode as e:
            return {"status": "ERROR", "message": "That code didn't match.", "attempts_left": e.attempts_left}, 403
        except PairLocked:
            return {"status": "ERROR", "message": "Too many wrong codes. Make a new code on the other device."}, 410
        except (OSError, ValueError, urllib.error.URLError, http.client.HTTPException) as e:
            last = str(e)[:160]
            errs.append((host, port, e))
    detail = [f"{h}:{p}: {str(e)[:120]}" for h, p, e in errs]
    if errs and all(_unreachable(e) for _, _, e in errs):
        import omni_node_words
        return {"status": "ERROR", "message": omni_node_words.PAIR_UNREACHABLE, "tried": detail}, 502
    return {"status": "ERROR", "message": f"Couldn't pair: {last}", "tried": detail}, 502

NODE_FEATURES.append("pair_invite_v2")   # v8.37.0: pairing QR carries no mesh key (offer secret + sealed key)

def pair_target_order(heard: list, qr_addrs: list) -> list:
    """Heard first, then the QR's, no repeats."""
    out = []
    for t in list(heard) + list(qr_addrs):
        t = (t[0], int(t[1]))
        if t not in out:
            out.append(t)
    return out

_UNREACHABLE_ERRNOS = {113, 101, 110, 10065, 10051, 10060}   # EHOSTUNREACH, ENETUNREACH, ETIMEDOUT (+ Windows)

def _unreachable(e) -> bool:
    """True when the address never answered at all (no route, no ARP reply, timed out). A refused
    connection or an HTTP answer means the device is there, so it isn't client isolation."""
    r = getattr(e, "reason", e)
    if isinstance(r, (socket.timeout, TimeoutError)):
        return True
    return getattr(r, "errno", None) in _UNREACHABLE_ERRNOS

def pair_list() -> dict:
    live = {pk for pk, v in dict(STATE.paired_live).items() if time.time() - v["last_seen"] < PAIRED_LIVE_TTL}
    peers = [qm.public_view(e, e["pubkey"] in live) for e in STATE.paired.entries()]
    peers.sort(key=lambda p: -p["paired_at"])
    return {"status": "OK", "quiet": quiet_status(), "peers": peers}

def pair_remove(data) -> tuple:
    pk = str((data or {}).get("pubkey", "")).strip().lower() if isinstance(data, dict) else ""
    if not qm.is_pubkey(pk):
        return {"status": "ERROR", "message": "pubkey must be 64 hex characters"}, 400
    if not unpair(pk):
        return {"status": "ERROR", "message": "not a paired device"}, 404
    return {"status": "OK", "removed": pk, "quiet": quiet_status()}, 200

def reconcile_with_peer(host: str, port: int) -> dict:
    """Client side of one catch-up: reconcile, pull what we lack (verified), push what they lack."""
    t0 = time.time()
    stats = {"peer": f"{host}:{port}", "rounds": 0, "bytes": 0, "need": 0, "have": 0, "stored": 0,
             "already": 0, "rejected": 0, "missing": 0, "pushed": 0, "push_failed": 0,
             "assets_fetched": 0, "assets_pushed": 0, "assets_failed": 0, "error": None}
    try:
        try:
            say_hello(host, port)        # lets a peer that can't dial us back serve this catch-up
        except Exception:
            pass
        ne = neg.Negentropy(neg.Storage(load_reconcile_items()))
        msg = ne.initiate()
        have, need = [], []
        while msg is not None:
            stats["rounds"] += 1
            if stats["rounds"] > RECONCILE_MAX_ROUNDS:
                raise RuntimeError("reconcile did not converge")
            code, resp, n = _peer_post(host, port, "/p2p/reconcile", {"negentropy": msg.hex()})
            stats["bytes"] += n
            if code != 200 or not isinstance(resp.get("negentropy"), str):
                raise RuntimeError(f"/p2p/reconcile answered {code}: {resp.get('message', '')}"[:200])
            msg, h, nd = ne.reconcile(bytes.fromhex(resp["negentropy"]))
            have += h
            need += nd
        need_ids = ["0x" + i.hex() for i in need]
        have_ids = ["0x" + i.hex() for i in have]
        stats["need"], stats["have"] = len(need_ids), len(have_ids)

        # Pull: fetch only the missing events, then verify each exactly like /p2p/sync does.
        pending = list(need_ids)
        while pending:
            batch, pending = pending[:FETCH_BATCH], pending[FETCH_BATCH:]
            code, resp, n = _peer_post(host, port, "/p2p/events", {"ids": batch}, timeout=30.0)
            stats["bytes"] += n
            if code != 200 or not isinstance(resp.get("events"), list):
                raise RuntimeError(f"/p2p/events answered {code}: {resp.get('message', '')}"[:200])
            asked = set(batch)
            got = set()
            for env in resp["events"]:
                eid = env.get("event_id") if isinstance(env, dict) else None
                if eid not in asked or eid in got:
                    stats["rejected"] += 1      # unrequested or duplicate: never stored
                    continue
                got.add(eid)
                result, status = process_and_store_event(env, origin_peer=host, relay=False)
                if status != 200:
                    stats["rejected"] += 1
                    print(f"[!] Catch-up from {host}:{port}: rejected {eid[:18]}... ({status}: {result.get('message', '')[:80]})", flush=True)
                elif result.get("result") == "ALREADY_EXISTS":
                    stats["already"] += 1
                else:
                    stats["stored"] += 1
                for sha in asset_refs(env.get("payload")):
                    if fetch_asset_from_peer(host, port, sha):
                        stats["assets_fetched"] += 1
                    else:
                        stats["assets_failed"] += 1
            rest = [e for e in batch if e not in got]
            if resp.get("truncated") and rest and len(got) > 0:
                pending = rest + pending     # response hit the size cap: ask again for the rest
            else:
                stats["missing"] += len(rest)

        # Push: send what the peer lacks through its normal /p2p/sync (it verifies them itself).
        if os.environ.get(CATCHUP_PUSH_ENV, "1").strip().lower() not in ("0", "false", "no"):
            for env in load_event_envelopes(have_ids):
                code, _, n = _peer_post(host, port, "/p2p/sync", env)
                stats["bytes"] += n
                if code == 200:
                    stats["pushed"] += 1
                    for sha in asset_refs(env.get("payload")):
                        if push_asset_to_peer(host, port, sha):
                            stats["assets_pushed"] += 1
                        else:
                            stats["assets_failed"] += 1
                else:
                    stats["push_failed"] += 1
    except Exception as e:
        stats["error"] = str(e)[:200]
    stats["duration_ms"] = int((time.time() - t0) * 1000)
    return stats

def run_catchup(wait: bool = False) -> dict:
    """One catch-up pass over every known peer. Returns {"peers": [stats...]} (or skipped)."""
    if not STATE.catchup_lock.acquire(blocking=wait, timeout=60 if wait else -1):
        return {"status": "SKIPPED", "message": "a catch-up run is already in progress"}
    try:
        results = [reconcile_with_peer(h, p) for h, p in catchup_peers()]
        summary = {"status": "OK", "at": int(time.time()), "peers": results}
        STATE.last_catchup = summary
        for r in results:
            if r["error"] or r["need"] or r["have"]:
                print(f"[✓] Catch-up {r['peer']}: rounds={r['rounds']} need={r['need']} stored={r['stored']} "
                      f"rejected={r['rejected']} pushed={r['pushed']} error={r['error']}", flush=True)
        return summary
    finally:
        STATE.catchup_lock.release()

def catchup_loop():
    """Startup run (the 'reconnect' case), then whenever a new peer appears or the interval passes."""
    time.sleep(_env_float(CATCHUP_STARTUP_DELAY_ENV, 5.0))
    interval = _env_float(CATCHUP_INTERVAL_ENV, 60.0)
    while True:
        try:
            run_catchup()
        except Exception as e:
            print(f"[!] Catch-up failed: {e}", flush=True)
        STATE.catchup_wake.clear()
        STATE.catchup_wake.wait(interval if interval > 0 else None)
        time.sleep(1.0)   # let a burst of beacons settle

def answer_reconcile(data: dict) -> tuple:
    """Server side of /p2p/reconcile: stateless, one negentropy message in, one out."""
    msg_hex = data.get("negentropy") if isinstance(data, dict) else None
    if not isinstance(msg_hex, str):
        return {"status": "ERROR", "message": "expected {\"negentropy\": \"<hex message>\"}"}, 400
    try:
        out, _, _ = neg.Negentropy(neg.Storage(load_reconcile_items())).reconcile(bytes.fromhex(msg_hex))
    except ValueError as e:
        return {"status": "ERROR", "message": f"bad negentropy message: {e}"}, 400
    return {"status": "OK", "negentropy": out.hex()}, 200

def answer_events(data: dict) -> tuple:
    """Server side of /p2p/events: the stored envelopes for the requested ids (max FETCH_BATCH)."""
    ids = data.get("ids") if isinstance(data, dict) else None
    if not isinstance(ids, list) or len(ids) > FETCH_BATCH:
        return {"status": "ERROR", "message": f"expected {{\"ids\": [...]}} with at most {FETCH_BATCH} ids"}, 400
    events, size, truncated = [], 0, False
    for env in load_event_envelopes(ids):
        n = len(json.dumps(env))
        if events and size + n > FETCH_MAX_RESPONSE:
            truncated = True
            break
        events.append(env)
        size += n
    return {"status": "OK", "events": events, "truncated": truncated}, 200


# --- Telemetry summary (v8.12.0): GET :5000/api/telemetry/summary ----------------------------------
# Aggregates only, for the Mesh Monitor app. Since-start counters come from TELEMETRY (in memory,
# reset on restart); store-wide numbers are read from SQLite and cached for a few seconds so a
# monitor polling every 10-15 s costs almost nothing. Never included: message/SDP contents, event
# payloads, peer IPs, the hub token, or any full key (pubkeys are cut to 12-char prefixes).
TELEMETRY_SCHEMA = 1
TELEMETRY_DB_CACHE_S = min(60.0, _env_float("OMNI_TELEMETRY_CACHE_S", 5.0))   # tests set 0
_TELEMETRY_DB_CACHE = {"at": 0.0, "value": None}
_TELEMETRY_DB_LOCK = threading.Lock()
DAY_MS = 86_400_000

def _ago(ts):
    """Seconds since a unix time, or None."""
    return None if not ts else round(max(0.0, time.time() - ts), 1)

def _prefix(key) -> str:
    return str(key or "")[:12]

def _store_stats(db_path: Path = None) -> dict:
    """Event-store-wide aggregates (cached TELEMETRY_DB_CACHE_S). Users = distinct signing identities:
    event authors plus payload.app_author_pubkey (the phone key inside a local app's envelope),
    this node's own key excluded. Activity uses each event's signed time."""
    db_path = db_path or _db_path()
    with _TELEMETRY_DB_LOCK:
        cached = _TELEMETRY_DB_CACHE["value"]
        if cached is not None and time.time() - _TELEMETRY_DB_CACHE["at"] < TELEMETRY_DB_CACHE_S:
            return cached
        out = {"total_events": 0, "unsigned_rows": 0, "last_event_ms": None, "db_bytes": 0,
               "by_action": {}, "identities": 0, "active_24h": 0, "active_7d": 0, "bug_reports": 0,
               "first_seen_7d": 0}
        if db_path.exists():
            out["db_bytes"] = sum(f.stat().st_size for f in (db_path, Path(str(db_path) + "-wal"))
                                  if f.exists())
            conn = sqlite3.connect(str(db_path))
            try:
                c = conn.cursor()
                out["total_events"] = c.execute("SELECT COUNT(*) FROM events;").fetchone()[0]
                out["unsigned_rows"] = c.execute(
                    "SELECT COUNT(*) FROM events WHERE signature IS NULL OR signature = '';").fetchone()[0]
                for action, n in c.execute("SELECT action, COUNT(*) FROM events GROUP BY action;"):
                    out["by_action"][str(action)[:64]] = n
                out["bug_reports"] = out["by_action"].get(BUG_REPORT_ACTION, 0)
                last = {}   # identity -> latest signed time (ms)
                first = {}
                for author, payload_json, ts_ms, ts in c.execute(
                        "SELECT author_pubkey, payload_json, ts_ms, timestamp FROM events WHERE id > 0;"):
                    t = int(ts_ms) if ts_ms is not None else int(round(float(ts or 0) * 1000))
                    if out["last_event_ms"] is None or t > out["last_event_ms"]:
                        out["last_event_ms"] = t
                    ids = {author}
                    if payload_json and "app_author_pubkey" in payload_json:
                        try:
                            app_key = json.loads(payload_json).get("app_author_pubkey")
                            if isinstance(app_key, str):
                                ids.add(app_key)
                        except (ValueError, AttributeError):
                            pass
                    for k in ids:
                        if not k or k == STATE.node_id or not _PUBKEY_RE.fullmatch(str(k)):
                            continue
                        last[k] = max(last.get(k, 0), t)
                        first[k] = min(first.get(k, t), t)
            finally:
                conn.close()
            now = now_ms()
            out["identities"] = len(last)
            out["active_24h"] = sum(1 for t in last.values() if now - t <= DAY_MS)
            out["active_7d"] = sum(1 for t in last.values() if now - t <= 7 * DAY_MS)
            out["first_seen_7d"] = sum(1 for t in first.values() if now - t <= 7 * DAY_MS)
        _TELEMETRY_DB_CACHE.update(at=time.time(), value=out)
        return out

def _finance_summary() -> dict:
    """Totals from the TEST credits ledger (replayed and re-verified like /api/credits/*). No
    per-account balances or pubkeys leave the hub here."""
    base = {"state": "ok", "test_only": True, "note": "test credits, no cash value",
            "treasury_fee_bps": TREASURY_FEE_BPS}
    try:
        ledger = replay_credit_ledger()
    except LedgerIntegrityError as e:
        return dict(base, state="integrity_failed", integrity="FAILED", detail=e.reason[:120])
    except Exception as e:
        return dict(base, state="error", detail=f"{type(e).__name__}"[:80])
    entries = ledger["entries"]
    kinds = {k: 0 for k in CREDIT_KINDS}
    issued = moved = fees = 0
    for e in entries:
        kinds[e["kind"]] = kinds.get(e["kind"], 0) + 1
        if e["kind"] == "grant":
            issued += e["amount"]
        elif e["kind"] in CREDIT_SIGNED_KINDS:
            moved += e["amount"]
        fees += e["fee"]
    accounts = [a for a in ledger["balances"] if a != CREDIT_TREASURY]
    return dict(base, integrity="VERIFIED", entries=len(entries), accounts=len(accounts),
                welcome_grants=len(ledger["welcomed"]), total_issued=issued, total_transferred=moved,
                fees_collected=fees, entries_by_kind=kinds,
                last_entry_ms=entries[-1]["ts_ms"] if entries else None)

# --- App check-ins (v8.16.0): consent version, app version, crash summary -> telemetry summary ------
# Fills the Mesh Monitor tiles that said "Not wired yet" (consent acceptances, app versions in the field,
# app crash rates). Privacy rules: the phone signs the check-in with its key so nobody can post for it,
# but the hub stores only a salted hash of the key (install id), never the key itself; no device model,
# no IP, no crash messages or stack traces: a crash is counted with an optional short kind
# ("FlutterError", "StateError"). Rows: installs not seen for 90 days and crash buckets older than
# 30 days are deleted; at most 10,000 installs. See Admin/docs/APP_TELEMETRY.md.
CHECKIN_TYPE = "omni.app-checkin.v1"
CHECKIN_FIELDS = {"type", "pubkey", "app", "app_version", "platform", "os_major", "consent_version",
                  "consent_accepted", "crashes", "ts", "sig"}
CHECKIN_PLATFORMS = ("android", "windows", "ios", "linux", "macos", "web")
CHECKIN_WINDOW_MS = 600_000
CHECKIN_MAX_INSTALLS = 10_000
CHECKIN_INSTALL_TTL_MS = 90 * 86_400_000
CRASH_BUCKET_TTL_MS = 30 * 86_400_000
_APP_ID_RE = re.compile(r"[a-z0-9_]{1,32}")
_APP_VERSION_RE = re.compile(r"[0-9A-Za-z.+-]{1,32}")
_CONSENT_VERSION_RE = re.compile(r"[0-9A-Za-z._-]{1,16}")
_CRASH_KIND_RE = re.compile(r"[A-Za-z0-9_.:]{1,64}")
CHECKIN_RATE = SlidingWindowLimiter(2, 60.0)     # per install: a check-in on start + one retry
CHECKIN_LOCK = threading.Lock()


def install_id(pubkey: str) -> str:
    """Salted, truncated hash of the app key: stable per install, not the key, not linkable to events
    without knowing the key."""
    return hashlib.sha256(b"omni-checkin-v1:" + bytes.fromhex(pubkey)).hexdigest()[:20]


def validate_checkin(data, now: int = None) -> dict:
    now = now_ms() if now is None else now
    if not isinstance(data, dict):
        raise ValueError("body must be a JSON object")
    unknown = set(data) - CHECKIN_FIELDS
    if unknown:
        raise ValueError(f"unknown field(s): {', '.join(sorted(unknown))} (no device ids, names or messages)")
    if data.get("type") != CHECKIN_TYPE:
        raise ValueError(f"'type' must be {CHECKIN_TYPE}")
    pk = data.get("pubkey")
    if not isinstance(pk, str) or not _PUBKEY_RE.fullmatch(pk):
        raise ValueError("'pubkey' must be a 64-char lowercase hex Ed25519 public key")
    for name, rx in (("app", _APP_ID_RE), ("app_version", _APP_VERSION_RE)):
        if not isinstance(data.get(name), str) or not rx.fullmatch(data[name]):
            raise ValueError(f"'{name}' is missing or malformed")
    if data.get("platform") not in CHECKIN_PLATFORMS:
        raise ValueError(f"'platform' must be one of {', '.join(CHECKIN_PLATFORMS)}")
    if "os_major" in data and (not isinstance(data["os_major"], int) or isinstance(data["os_major"], bool)
                               or not 0 <= data["os_major"] <= 99):
        raise ValueError("'os_major' must be an integer 0-99 (e.g. Android 15 -> 15)")
    cv = data.get("consent_version")
    if cv is not None and (not isinstance(cv, str) or not _CONSENT_VERSION_RE.fullmatch(cv)):
        raise ValueError("'consent_version' must be null or 1-16 chars")
    if not isinstance(data.get("consent_accepted"), bool):
        raise ValueError("'consent_accepted' must be true or false")
    cr = data.get("crashes")
    if cr is not None:
        if not isinstance(cr, dict) or set(cr) - {"count", "last_kind"} or "count" not in cr:
            raise ValueError("'crashes' must be {\"count\": n, \"last_kind\"?: \"ExceptionType\"}")
        if not isinstance(cr["count"], int) or isinstance(cr["count"], bool) or not 0 <= cr["count"] <= 1000:
            raise ValueError("'crashes.count' must be 0-1000 (crashes since the last check-in)")
        if "last_kind" in cr and (not isinstance(cr["last_kind"], str) or not _CRASH_KIND_RE.fullmatch(cr["last_kind"])):
            raise ValueError("'crashes.last_kind' must be an exception type name only (no message, no stack)")
    ts = data.get("ts")
    if not isinstance(ts, int) or isinstance(ts, bool):
        raise ValueError("'ts' must be an integer (milliseconds)")
    sig = data.get("sig")
    if not isinstance(sig, str) or not _USER_SIG_RE.fullmatch(sig):
        raise ValueError("'sig' must be a 128-char lowercase hex Ed25519 signature")
    if abs(now - ts) > CHECKIN_WINDOW_MS:
        raise PermissionError("stale or future 'ts' (must be within 10 minutes of the hub clock)")
    if not _ed25519_ok(pk, sig, card_signing_bytes(data)):
        raise PermissionError("bad signature: must be by 'pubkey' over every field except sig")
    return data


def _checkins_db():
    conn = sqlite3.connect(str(_db_path()), timeout=10.0)
    conn.execute("CREATE TABLE IF NOT EXISTS app_checkins (install TEXT NOT NULL, app TEXT NOT NULL, "
                 "app_version TEXT NOT NULL, platform TEXT NOT NULL, os_major INTEGER, consent_version TEXT, "
                 "consent_accepted INTEGER NOT NULL, first_seen_ms INTEGER NOT NULL, last_seen_ms INTEGER NOT NULL, "
                 "PRIMARY KEY (install, app))")
    conn.execute("CREATE TABLE IF NOT EXISTS app_crashes (day TEXT NOT NULL, app TEXT NOT NULL, "
                 "app_version TEXT NOT NULL, kind TEXT NOT NULL, count INTEGER NOT NULL, "
                 "PRIMARY KEY (day, app, app_version, kind))")
    return conn


def _ble_rpa_candidates() -> list:
    """[(peer pubkey, rpa key)] for every pairing, sorted so frames and resolution are stable.
    Pairings are the only holders of a key that can make or resolve a 0xFFA0 token."""
    out = []
    for e in STATE.paired.entries():
        mk = e.get("mesh_key") or b""
        if len(mk) == 32:
            out.append((e["pubkey"], ble_engine.rpa_key(mk)))
    return sorted(out)


def ble_advert() -> dict:
    """GET :5000/api/ble/advert (loopback): the 0xFFA0 service data the radio layer should advertise
    now. A rotating token only paired peers resolve; never a byte of the node key. With no pairing
    nobody could resolve it, so the advert is off (`enabled: false`). The radio layer restarts the
    advertisement whenever `service_data_hex` changes, so the random address rotates with it."""
    cands = _ble_rpa_candidates()
    cur = BLE_RPA.current(STATE.node_id, [k for _, k in cands])
    frame = cur["frame"]
    return {"status": "OK", "enabled": bool(frame), "reason": "" if frame else "no_paired_peers",
            "service_uuid": ble_engine.OMNI_BLE_SERVICE_UUID_STR, "service_data_hex": frame.hex(),
            "frame_version": ble_engine.RPA_FRAME_VERSION, "rotate_s": ble_engine.RPA_PERIOD_S,
            "expires_in_s": cur["expires_in_s"]}


def ble_nearby_report(data) -> tuple:
    """POST :5000/api/ble/nearby (loopback + local token): the node's radio layer reports the raw
    0xFFA0 service data it heard (hex). Each value is resolved against the paired keys: a match
    records that paired peer as nearby (in memory, never on disk); anything else - a stranger, a
    replay from an older period, a legacy key-prefix frame - is counted and dropped, never stored.
    Body: {"seen": ["<40 hex>", ...]} (at most 64). Answer: {kept, unresolved, nearby, resolved}
    where `resolved` echoes the frames that matched, so the radio layer knows whom to introduce
    itself to (it never learns who they are from this answer)."""
    if not isinstance(data, dict):
        return {"status": "ERROR", "message": "body must be a JSON object"}, 400
    seen = data.get("seen")
    if not isinstance(seen, list) or len(seen) > 64:
        return {"status": "ERROR", "message": "'seen' must be a list of at most 64 service-data values"}, 400
    cands = _ble_rpa_candidates()
    kept, unresolved, resolved = 0, 0, []
    for raw in seen:
        frame = ble_engine.parse_rpa_frame(raw) if isinstance(raw, str) else None
        peer = ble_engine.resolve_rpa_frame(frame, cands) if frame else None
        if peer and BLE_NEARBY.note(ble_engine.key_prefix_hex(peer)):
            kept += 1
            resolved.append(frame.hex())
        else:
            unresolved += 1
            BLE_NEARBY.rejected += 1
    TELEMETRY.inc("ble_sightings_reported", kept)
    TELEMETRY.inc("ble_sightings_unresolved", unresolved)
    return {"status": "OK", "kept": kept, "unresolved": unresolved, "resolved": resolved,
            "nearby": BLE_NEARBY.snapshot()["nearby"]}, 200


def ble_met_report(data) -> tuple:
    """POST :5000/api/ble/met (loopback + local token): the node's radio layer hands in a
    full introduction it received over a BLE GATT exchange. Body:
    {"node_id", "mesh_id", "name", "endpoints": [{"host", "port"}], "ts", "sig"} where sig
    is the peer's Ed25519 signature over hello_bytes(node_id, mesh_id, ts) - the
    omni.p2p.hello.v1 bytes, so no new crypto format. A verified introduction is stored
    persistently (BLE_MET) and every dialable endpoint is registered at once through the
    radio-peer path, so catch-up syncs with it on the next wake; the stored record's
    endpoints also join the catch-up dial set for a day after the meeting. Note the
    signature covers the identity (node_id/mesh/ts), not the endpoints: endpoints stay
    dial hints, and the sync they trigger is itself signature-gated end to end.
    """
    if not isinstance(data, dict):
        return {"status": "ERROR", "message": "body must be a JSON object"}, 400
    node_id = str(data.get("node_id", "")).strip().lower()
    if len(node_id) != 64 or any(c not in "0123456789abcdef" for c in node_id):
        return {"status": "ERROR", "message": "node_id must be the full 64-hex public key"}, 400
    if node_id == STATE.node_id:
        return {"status": "ERROR", "message": "that is this node"}, 400
    mesh_id = str(data.get("mesh_id", ""))
    ts = data.get("ts")
    if not isinstance(ts, int) or isinstance(ts, bool) or abs(now_ms() - ts) > HELLO_WINDOW_MS:
        return {"status": "ERROR", "message": "'ts' missing or outside the 5 minute window"}, 400
    if not _ed25519_ok(node_id, str(data.get("sig", "")), hello_bytes(node_id, mesh_id, ts)):
        BLE_MET.rejected += 1
        TELEMETRY.inc("ble_met_rejected")
        return {"status": "ERROR", "message": "bad introduction signature"}, 401
    if mesh_id != STATE.mesh_id:
        BLE_MET.rejected += 1
        return {"status": "ERROR", "message": "introduction is for a different mesh"}, 403
    if not is_trusted(node_id, STATE.trusted_keys):
        BLE_MET.rejected += 1
        return {"status": "ERROR", "message": "node key not on this mesh's allowlist"}, 403
    endpoints = []
    raw_eps = data.get("endpoints")
    if isinstance(raw_eps, list):
        for ep in raw_eps[:4]:
            if not isinstance(ep, dict):
                continue
            host = str(ep.get("host") or "").strip().strip("[]")
            try:
                port = int(ep.get("port") or P2P_SYNC_PORT)
            except (TypeError, ValueError):
                continue
            if host and _RADIO_HOST_RE.fullmatch(host) and 0 < port < 65536:
                endpoints.append({"host": host, "port": port})
    name = str(data.get("name") or "")[:64]
    BLE_MET.record(node_id, mesh_id, name, endpoints)
    registered = 0
    for ep in endpoints:
        _, code = add_radio_peer({"host": ep["host"], "port": ep["port"],
                                  "transport": "ble", "node_hash": node_id})
        if code == 200:
            registered += 1
    TELEMETRY.inc("ble_met_accepted")
    print(f"[✓] BLE introduction: met {name or node_id[:8]} ({node_id[:8]}), "
          f"{registered} endpoint(s) registered for sync", flush=True)
    return {"status": "OK", "stored": True, "registered": registered, "node_id": node_id}, 200


def _own_introduction() -> dict:
    """This node's signed BLE introduction (make_hello()'s omni.p2p.hello.v1 signature, 5-minute window).
    Since v8.36.0 it is never served in the clear: it leaves this node only inside a completed GATT
    handshake (ble_intro_step), encrypted to a peer that proved the pairing. The name is the encounters
    display name when the user set one."""
    h = make_hello()
    try:
        name = ENCOUNTERS.display_name or ""
    except Exception:
        name = ""
    return {"node_id": h["node_id"], "mesh_id": STATE.mesh_id, "name": name, "ts": h["ts"], "sig": h["sig"]}


def _pairing_keys(derive) -> list:
    """[(peer pubkey, derive(mesh key))] for every pairing, sorted."""
    out = []
    for e in STATE.paired.entries():
        mk = e.get("mesh_key") or b""
        if len(mk) == 32:
            out.append((e["pubkey"], derive(mk)))
    return sorted(out)


def _intro_endpoints(raw) -> list:
    out = []
    for ep in (raw if isinstance(raw, list) else [])[:4]:
        if not isinstance(ep, dict):
            continue
        host = str(ep.get("host") or "").strip().strip("[]")
        try:
            port = int(ep.get("port") or P2P_SYNC_PORT)
        except (TypeError, ValueError):
            continue
        if host and _RADIO_HOST_RE.fullmatch(host) and 0 < port < 65536:
            out.append({"h": host, "p": port})
    return out


def _intro_payload(endpoints: list) -> bytes:
    o = _own_introduction()
    return json.dumps({"h": o["node_id"], "m": o["mesh_id"], "n": o["name"], "t": o["ts"], "s": o["sig"],
                       "e": endpoints}, separators=(",", ":")).encode("utf-8")


def _intro_hand_in(peer_id: str, raw: bytes) -> bool:
    """A peer's introduction, decrypted inside a handshake whose proof named the pairing `peer_id`.
    It must be that peer's own signed introduction (no presenting someone else's), then it goes
    through the same checks as POST /api/ble/met."""
    try:
        b = json.loads(raw.decode("utf-8"))
        if not isinstance(b, dict) or str(b.get("h", "")).lower() != peer_id:
            raise ValueError
        body = {"node_id": b["h"], "mesh_id": b.get("m", ""), "name": b.get("n", ""), "ts": b.get("t"),
                "sig": b.get("s", ""), "endpoints": [{"host": e.get("h"), "port": e.get("p")}
                                                      for e in (b.get("e") or []) if isinstance(e, dict)]}
    except (ValueError, KeyError, TypeError, AttributeError, UnicodeDecodeError):
        BLE_MET.rejected += 1
        TELEMETRY.inc("ble_intro_bad_payload")
        return False
    _, code = ble_met_report(body)
    return code == 200


def ble_intro_step(data) -> tuple:
    """POST :5000/api/ble/intro (loopback + local token, v8.36.0): one step of the GATT introduction
    handshake (omni_ble_discovery_engine.BleIntro). The radio layer only carries bytes:
      client start  {"role":"client","token":"<resolved 0xFFA0 frame>","endpoints":[{host,port}]} -> M1
      client step   {"role":"client","sid","msg":"<hex from the peer>"}                       -> M3 / M5
      server step   {"role":"server","sid"?,"msg":"<hex written by the peer>","endpoints":[..]} -> M2 / M4
    Answer {sid, msg (hex to send, may be ""), done, close}. close=true means: drop the connection, send
    nothing. No key, node id, nonce or token is ever logged."""
    if not isinstance(data, dict):
        return {"status": "ERROR", "message": "body must be a JSON object"}, 400
    role = data.get("role")
    sid = str(data.get("sid") or "")
    try:
        msg = bytes.fromhex(str(data.get("msg") or ""))
    except ValueError:
        return {"status": "ERROR", "message": "msg must be hex"}, 400
    closed = lambda why, code=200: ({"status": "OK", "close": True, "done": False, "msg": "", "sid": "",
                                     "reason": why}, code)
    try:
        if role == "client" and not sid:
            frame = ble_engine.parse_rpa_frame(data.get("token")) if isinstance(data.get("token"), str) else None
            peer = ble_engine.resolve_rpa_frame(frame, _ble_rpa_candidates()) if frame else None
            keys = dict(_pairing_keys(ble_engine.intro_key))
            if not peer or peer not in keys:
                return closed("not a paired peer", 404)
            sid, m1 = BLE_INTRO.client_start(peer, keys[peer], _intro_payload(_intro_endpoints(data.get("endpoints"))))
            return {"status": "OK", "sid": sid, "msg": m1.hex(), "done": False, "close": False}, 200
        if role == "client":
            r = BLE_INTRO.client_step(sid, msg)
        elif role == "server":
            eps = _intro_endpoints(data.get("endpoints"))
            r = BLE_INTRO.server_step(sid or None, msg, _pairing_keys(ble_engine.intro_key),
                                      lambda _peer: _intro_payload(eps))
            sid = r.get("sid", sid)
        else:
            return {"status": "ERROR", "message": "role must be client or server"}, 400
    except ble_engine.IntroError as e:
        TELEMETRY.inc("ble_intro_refused")
        return closed(str(e), 429 if str(e) in ("rate limited", "busy") else 200)
    met = False
    if r.get("done"):
        met = _intro_hand_in(r["peer"], r["payload"])
        TELEMETRY.inc("ble_intro_completed" if met else "ble_intro_payload_refused")
    # v8.36.3: a finished exchange is done=true, close=false. close=true means "refused: drop the link and
    # send nothing" (the contract above, and how Omni Node reads it), so the 8.36.0-8.36.2 answer
    # close=done made the client's radio throw away M5 and log client_refused (http_200): the server
    # phone never got the client's introduction, and the client's own "met" was never counted.
    return {"status": "OK", "sid": sid, "msg": r["reply"].hex(), "done": bool(r.get("done")),
            "close": False, "met": met}, 200


def aware_token() -> dict:
    """GET :5000/api/radio/aware-token (loopback, v8.36.0): what the Wi-Fi Aware publish carries in its
    service-specific info - a rotating resolvable frame keyed by HKDF(mesh key, "OMNI_AWARE_RPA_V1"),
    never the node key. With no pairing there is nobody to be found by, so publishing is off."""
    cands = _pairing_keys(ble_engine.aware_key)
    cur = BLE_AWARE.current(STATE.node_id, [k for _, k in cands])
    frame = cur["frame"]
    return {"status": "OK", "enabled": bool(frame), "reason": "" if frame else "no_paired_peers",
            "token_hex": frame.hex(), "frame_version": ble_engine.RPA_FRAME_VERSION,
            "expires_in_s": cur["expires_in_s"]}


def _aware_resolve(raw) -> str | None:
    frame = ble_engine.parse_rpa_frame(raw) if isinstance(raw, str) else None
    return ble_engine.resolve_rpa_frame(frame, _pairing_keys(ble_engine.aware_key)) if frame else None


def aware_resolve(data) -> tuple:
    """POST :5000/api/radio/aware-resolve (loopback + local token): {"seen": [token hex, ...]} ->
    {"resolved": [the tokens that are paired peers]}. Who they are stays in the daemon."""
    seen = data.get("seen") if isinstance(data, dict) else None
    if not isinstance(seen, list) or len(seen) > 16:
        return {"status": "ERROR", "message": "'seen' must be a list of at most 16 tokens"}, 400
    resolved = [t.lower() for t in seen if isinstance(t, str) and _aware_resolve(t)]
    TELEMETRY.inc("aware_tokens_unresolved", len(seen) - len(resolved))
    return {"status": "OK", "resolved": resolved}, 200


_AWARE_PSK_TOKEN = [None]


def _aware_psk_authorized(handler) -> bool:
    """aware-psk always wants the local token, even when OMNI_LOCAL_TOKEN is off for other routes."""
    tok = STATE.local_token
    if not tok:
        if _AWARE_PSK_TOKEN[0] is None:
            try:
                _AWARE_PSK_TOKEN[0] = load_or_create_local_token()
            except OSError:
                return False
        tok = _AWARE_PSK_TOKEN[0]
    return (check_local_token(handler.headers.get(LOCAL_TOKEN_HEADER), tok)
            or check_bearer(handler.headers.get("Authorization"), tok))


def aware_psk(handler, data) -> tuple:
    """POST :5000/api/radio/aware-psk (loopback + local token, v8.36.1): {"peer": the peer's Aware token,
    "own": this node's token as the peer saw it} -> {"passphrase"} for the Wi-Fi Aware data path. Only a
    peer token that resolves to a pairing, and an own token that resolves to this node under that same
    pairing, get one; anything else is 404 with no passphrase. The passphrase is never logged or stored."""
    if not _is_loopback(handler.client_address[0]):
        return {"status": "ERROR", "message": "loopback only"}, 403
    if not _aware_psk_authorized(handler):
        TELEMETRY.inc("local_token_failures")
        return {"status": "ERROR", "message": "missing or invalid local token"}, 401
    if not isinstance(data, dict):
        return {"status": "ERROR", "message": "expected {peer, own}"}, 400
    peer_f = ble_engine.parse_rpa_frame(data.get("peer")) if isinstance(data.get("peer"), str) else None
    own_f = ble_engine.parse_rpa_frame(data.get("own")) if isinstance(data.get("own"), str) else None
    if peer_f is None or own_f is None or peer_f == own_f:
        return {"status": "ERROR", "message": "'peer' and 'own' must be two Aware tokens"}, 400
    peer_id = ble_engine.resolve_rpa_frame(peer_f, _pairing_keys(ble_engine.aware_key))
    mk = b""
    for e in STATE.paired.entries() if peer_id else []:
        if e.get("pubkey") == peer_id and len(e.get("mesh_key") or b"") == 32:
            mk = e["mesh_key"]
            break
    if not mk or ble_engine.resolve_rpa_frame(own_f, [(STATE.node_id, ble_engine.aware_key(mk))]) != STATE.node_id:
        TELEMETRY.inc("aware_psk_refused")
        return {"status": "ERROR", "message": "unknown peer"}, 404
    TELEMETRY.inc("aware_psk_issued")
    return {"status": "OK", "passphrase": ble_engine.aware_passphrase(mk, peer_f, own_f)}, 200


def app_checkin(data) -> tuple:
    try:
        c = validate_checkin(data)
    except PermissionError as e:
        TELEMETRY.inc("app_checkins_rejected")
        return {"status": "ERROR", "message": str(e)}, 401
    except ValueError as e:
        TELEMETRY.inc("app_checkins_rejected")
        return {"status": "ERROR", "message": str(e)}, 400
    inst = install_id(c["pubkey"])
    if not CHECKIN_RATE.allow(inst + ":" + c["app"]):
        return {"status": "ERROR", "message": "rate limited: one check-in per app start"}, 429
    now = now_ms()
    day = time.strftime("%Y-%m-%d", time.gmtime(now / 1000))
    crashes = (c.get("crashes") or {}).get("count", 0)
    with CHECKIN_LOCK:
        conn = _checkins_db()
        try:
            conn.execute("DELETE FROM app_checkins WHERE last_seen_ms < ?", (now - CHECKIN_INSTALL_TTL_MS,))
            cutoff = time.strftime("%Y-%m-%d", time.gmtime((now - CRASH_BUCKET_TTL_MS) / 1000))
            conn.execute("DELETE FROM app_crashes WHERE day < ?", (cutoff,))
            known = conn.execute("SELECT 1 FROM app_checkins WHERE install = ? AND app = ?", (inst, c["app"])).fetchone()
            if not known and conn.execute("SELECT COUNT(*) FROM app_checkins").fetchone()[0] >= CHECKIN_MAX_INSTALLS:
                return {"status": "ERROR", "message": "check-in table full"}, 503
            conn.execute("INSERT INTO app_checkins (install, app, app_version, platform, os_major, consent_version, "
                         "consent_accepted, first_seen_ms, last_seen_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) "
                         "ON CONFLICT(install, app) DO UPDATE SET app_version = excluded.app_version, "
                         "platform = excluded.platform, os_major = excluded.os_major, "
                         "consent_version = excluded.consent_version, consent_accepted = excluded.consent_accepted, "
                         "last_seen_ms = excluded.last_seen_ms",
                         (inst, c["app"], c["app_version"], c["platform"], c.get("os_major"),
                          c.get("consent_version"), int(c["consent_accepted"]), now, now))
            if crashes:
                kind = (c.get("crashes") or {}).get("last_kind", "unknown")
                conn.execute("INSERT INTO app_crashes (day, app, app_version, kind, count) VALUES (?, ?, ?, ?, ?) "
                             "ON CONFLICT(day, app, app_version, kind) DO UPDATE SET count = count + excluded.count",
                             (day, c["app"], c["app_version"], kind, crashes))
            conn.commit()
        finally:
            conn.close()
    TELEMETRY.inc("app_checkins_ok")
    return {"status": "OK", "install_id": inst, "recorded": {"crashes": crashes}}, 200


def app_telemetry_summary(db_path: Path = None) -> tuple:
    """(users_part, services_part) for /api/telemetry/summary. Aggregates only."""
    db_path = db_path or _db_path()
    empty_u = {"installs": 0, "active_24h": 0, "active_7d": 0, "consent": {"accepted": 0, "not_accepted": 0,
               "by_version": {}}, "app_versions": {}, "platforms": {}, "basis": "signed app check-ins "
               "(POST /api/telemetry/app-checkin), one row per install+app, 90-day retention"}
    empty_s = {"last_24h": 0, "last_7d": 0, "by_app": {}, "top_kinds": {}, "basis": "crash counts reported in "
               "app check-ins (no messages or stacks), daily buckets, 30-day retention"}
    if not db_path.exists():
        return empty_u, empty_s
    now = now_ms()
    conn = sqlite3.connect(str(db_path))
    try:
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "app_checkins" not in tables:
            return empty_u, empty_s
        rows = conn.execute("SELECT install, app, app_version, platform, consent_version, consent_accepted, "
                            "last_seen_ms FROM app_checkins WHERE last_seen_ms >= ?",
                            (now - CHECKIN_INSTALL_TTL_MS,)).fetchall()
        crash_rows = conn.execute("SELECT day, app, kind, count FROM app_crashes").fetchall() \
            if "app_crashes" in tables else []
    finally:
        conn.close()
    u = json.loads(json.dumps(empty_u))
    installs = {r[0] for r in rows}
    u["installs"] = len(installs)
    u["active_24h"] = len({r[0] for r in rows if now - r[6] <= 86_400_000})
    u["active_7d"] = len({r[0] for r in rows if now - r[6] <= 7 * 86_400_000})
    latest = {}
    for r in rows:   # per install, the most recent check-in decides consent
        if r[0] not in latest or r[6] > latest[r[0]][6]:
            latest[r[0]] = r
    for r in latest.values():
        u["consent"]["accepted" if r[5] else "not_accepted"] += 1
        if r[4]:
            u["consent"]["by_version"][r[4]] = u["consent"]["by_version"].get(r[4], 0) + 1
    for r in rows:
        av = u["app_versions"].setdefault(r[1], {})
        av[r[2]] = av.get(r[2], 0) + 1
        u["platforms"][r[3]] = u["platforms"].get(r[3], 0) + 1
    s = json.loads(json.dumps(empty_s))
    today = time.strftime("%Y-%m-%d", time.gmtime(now / 1000))
    week = {time.strftime("%Y-%m-%d", time.gmtime((now - i * 86_400_000) / 1000)) for i in range(7)}
    for day, app, kind, n in crash_rows:
        if day in week:
            s["last_7d"] += n
            s["by_app"][app] = s["by_app"].get(app, 0) + n
            s["top_kinds"][kind] = s["top_kinds"].get(kind, 0) + n
        if day == today:
            s["last_24h"] += n
    s["top_kinds"] = dict(sorted(s["top_kinds"].items(), key=lambda kv: -kv[1])[:10])
    s["last_24h_note"] = "today's UTC bucket"
    return u, s

def build_telemetry_summary() -> dict:
    counts, last = TELEMETRY.snapshot()
    c = lambda k: counts.get(k, 0)
    now = time.time()
    with STATE.lock:
        peers = [p for p in STATE.active_peers.values() if now - p["last_seen"] < 15.0]
        peer_prefixes = sorted({_prefix(p.get("node_id")) for p in peers if p.get("node_id")})
        omnimind_age = (now - STATE.omnimind_received_at) if STATE.omnimind_telemetry is not None else None
        last_catchup = STATE.last_catchup
    sig = SIGNAL_MAILBOX.stats()
    turn_urls = os.environ.get(TURN_URLS_ENV, "").strip()
    turn_secret = os.environ.get(TURN_SECRET_ENV, "").strip()
    store = _store_stats()

    catchup = None
    if last_catchup and last_catchup.get("status") == "OK":
        runs = last_catchup.get("peers", [])
        catchup = {"at_ago_s": _ago(last_catchup.get("at")), "peers": len(runs),
                   "errors": sum(1 for r in runs if r.get("error")),
                   **{k: sum(int(r.get(k) or 0) for r in runs)
                      for k in ("need", "have", "stored", "rejected", "pushed", "push_failed", "rounds")}}
    p2p_last = max([last.get(k) or 0 for k in ("p2p_sync_requests", "events_stored_peer")] or [0]) or None

    protocols = [
        {"id": "tcp_api", "name": f"TCP app API (:{TELEMETRY_PORT} telemetry, :{CONTINUITY_IPC_PORT} events)", "state": "up",
         "listen": hub_listen_hosts(), "ports": [TELEMETRY_PORT, CONTINUITY_IPC_PORT],
         "remote_hub": HUB_REMOTE, "last_seen_ago_s": _ago(max(last.get("api_requests_loopback") or 0,
                                                               last.get("api_requests_remote") or 0) or None),
         "counts": {"loopback_requests": c("api_requests_loopback"), "remote_requests": c("api_requests_remote")}},
        {"id": "p2p_sync", "name": "P2P event sync (HTTP :%d /p2p/sync)" % P2P_SYNC_PORT, "state": "up",
         "listen": [P2P_HOST], "ports": [P2P_SYNC_PORT], "last_seen_ago_s": _ago(p2p_last),
         "counts": {"requests": c("p2p_sync_requests"), "events_from_peers": c("events_stored_peer"),
                    "relay_ok": c("relay_ok"), "relay_failed": c("relay_failed"),
                    "rejected_mesh": c("p2p_rejected_mesh")}},
        {"id": "udp_discovery", "name": "UDP LAN discovery beacons (:%d)" % UDP_DISCOVERY_PORT,
         "state": "up" if STATE.udp_listener == "listening" else "down", "detail": STATE.udp_listener,
         "ports": [UDP_DISCOVERY_PORT], "last_seen_ago_s": _ago(last.get("beacons_accepted")),
         "last_sent_ago_s": _ago(last.get("beacons_sent")), "active_peers": len(peers),
         "peer_pubkey_prefixes": peer_prefixes[:32], "require_signed": REQUIRE_SIGNED_BEACONS,
         "counts": {"sent": c("beacons_sent"), "accepted": c("beacons_accepted"),
                    "rejected_signature": c("beacons_rejected_signature"),
                    "rejected_mesh": c("beacons_rejected_mesh")}},
        {"id": "ble_discovery", "name": "BLE discovery (0xFFA0 resolvable token, proximity only)",
         "state": "up", "detail": "rotating tokens only paired peers resolve; hints only, never peers",
         "last_seen_ago_s": BLE_NEARBY.snapshot()["last_seen_ago_s"], "nearby": BLE_NEARBY.snapshot()["nearby"],
         "counts": {"reports": BLE_NEARBY.snapshot()["reports"], "rejected": BLE_NEARBY.snapshot()["rejected"],
                    "met": BLE_MET.count(), "met_accepted": BLE_MET.snapshot()["accepted"],
                    "met_rejected": BLE_MET.snapshot()["rejected"]}},
        {"id": "negentropy", "name": "Catch-up sync (negentropy v1)",
         "state": "idle" if catchup is None else ("degraded" if catchup["errors"] else "up"),
         "static_peers": len(STATE.sync_peers), "interval_s": _env_float(CATCHUP_INTERVAL_ENV, 60.0),
         "last_run": catchup,
         "last_seen_ago_s": _ago(max(last.get("catchup_served_reconcile") or 0,
                                     last_catchup.get("at") if last_catchup and last_catchup.get("at") else 0) or None),
         "counts": {"served_reconcile": c("catchup_served_reconcile"), "served_events": c("catchup_served_events"),
                    "denied_unknown_peer": c("catchup_denied_unknown_peer")}},
        {"id": "signaling", "name": "OmniCast signaling mailbox (memory only)", "state": "up",
         "queued": sig["queued"], "recipients": sig["recipients"], "ttl_s": int(SIGNAL_TTL_S),
         "last_seen_ago_s": _ago(max(last.get("signal_sends_ok") or 0, last.get("signal_polls_ok") or 0) or None),
         "counts": {"sends_ok": c("signal_sends_ok"), "sends_rejected": c("signal_sends_rejected"),
                    "polls_ok": c("signal_polls_ok"), "delivered": c("signal_delivered"),
                    "ice_config_ok": c("signal_ice_config_ok")}},
        {"id": "turn", "name": "TURN relay credentials (ice-config)",
         "state": "configured" if (turn_urls and turn_secret) else "off",
         "configured": bool(turn_urls and turn_secret),
         "detail": None if (turn_urls and turn_secret) else (
             f"{TURN_URLS_ENV} set but {TURN_SECRET_ENV} missing" if turn_urls else "STUN only"),
         "last_seen_ago_s": _ago(last.get("signal_ice_config_ok"))},
    ]

    hub_token_age = None
    if HUB_REMOTE:
        try:
            hub_token_age = round(now - hub_token_path().stat().st_mtime, 1)
        except OSError:
            hub_token_age = None
    rejected_sig_by_code = {k.rsplit("_", 1)[1]: v for k, v in counts.items()
                            if k.startswith("signal_sends_rejected_")}
    security = {
        "events_stored_local_signed": c("events_stored_local"),
        "events_verified_from_peers": c("events_stored_peer"),
        "events_rejected_signature": c("events_rejected_signature"),
        "events_rejected_untrusted": c("events_rejected_untrusted"),
        "events_rejected_invalid": c("events_rejected_invalid"),
        "events_duplicate": c("events_duplicate"),
        "last_signature_reject_ago_s": _ago(last.get("events_rejected_signature")),
        "signal_sends_rejected": c("signal_sends_rejected"),
        "signal_sends_rejected_by_status": rejected_sig_by_code,
        "signal_polls_rejected": c("signal_polls_rejected"),
        "beacons_rejected_signature": c("beacons_rejected_signature"),
        "bearer_auth_failures": c("bearer_auth_failures"),
        "last_bearer_failure_ago_s": _ago(last.get("bearer_auth_failures")),
        "remote_denied_loopback_only": c("api_denied_loopback_only"),
        "trusted_keys_allowlist": None if STATE.trusted_keys is None else len(STATE.trusted_keys),
        "remote_hub": HUB_REMOTE,
        "hub_token_age_s": hub_token_age,
        "unsigned_rows_in_store": store["unsigned_rows"],
    }
    users = {
        "identities_seen": store["identities"], "active_24h": store["active_24h"],
        "active_7d": store["active_7d"], "new_7d": store["first_seen_7d"],
        "bug_reports": store["bug_reports"],
        "basis": "distinct signing pubkeys in stored events (author or app_author_pubkey), "
                 "this node excluded; activity by signed event time",
    }
    try:
        users["app_checkins"], app_crashes = app_telemetry_summary()
    except Exception as e:
        users["app_checkins"], app_crashes = {"state": "error", "detail": type(e).__name__}, {"state": "error"}
    services = {
        "app_crashes": app_crashes,
        "daemon_version": VERSION, "uptime_seconds": round(now - STATE.start_time, 1),
        "node_id_prefix": _prefix(STATE.node_id), "mesh_id": STATE.mesh_id,
        "event_store": {"total_events": store["total_events"], "db_bytes": store["db_bytes"],
                        "last_event_ago_s": None if store["last_event_ms"] is None
                        else round(max(0, now_ms() - store["last_event_ms"]) / 1000.0, 1),
                        "events_by_action": dict(sorted(store["by_action"].items(),
                                                        key=lambda kv: -kv[1])[:20])},
        "omnimind_agent": {"live": omnimind_age is not None and omnimind_age < OMNIMIND_STALE_SECONDS,
                           "last_report_ago_s": None if omnimind_age is None else round(omnimind_age, 1)},
    }
    # Capability states (v8.32.0): every area the Mesh Monitor shows that no
    # live counter feeds. The daemon reports its own state honestly - module
    # present but not run, parked behind a product/legal gate, or genuinely
    # fed elsewhere - so the monitor renders facts, not app-side guesses.
    capabilities = {
        "gossipsub": {"state": "not_wired", "module": "Admin/omni_gossipsub_swarm_router.py",
                      "detail": "module present in the daemon tree but not run by the live server; "
                                "events relay over HTTP /p2p/sync"},
        "ble_discovery": {"state": "wired", "module": "Admin/omni_ble_discovery_engine.py",
                          "detail": "the node radio layer advertises a rotating 0xFFA0 token only paired "
                                    "peers resolve (no key bytes on air) and reports what it hears to "
                                    "POST /api/ble/nearby; node-health 'ble' shows paired peers near. "
                                    "Proximity only: sightings never create peers"},
        "nat_hole_punching": {"state": "not_wired", "module": "Admin/omni_ice_cgnat_hole_puncher.py",
                              "detail": "module present but not wired in; nodes behind NAT meet "
                                        "through a reachable relay peer instead"},
        "call_media_stats": {"state": "not_wired",
                             "detail": "only the signaling mailbox is live; a call-media stats "
                                       "feed from the apps would fill this"},
        "hardware_attestation": {"state": "not_wired",
                                 "detail": "no device attestation check (e.g. Android key "
                                           "attestation) is verified by this hub yet"},
        "store_encryption": {"state": "not_wired",
                             "detail": "events are stored in plain SQLite (WAL); at-rest "
                                       "encryption is planned at the app layer (AES-GCM via the "
                                       "already-required cryptography library), no SQLCipher "
                                       "native dependency"},
        "subscriptions": {"state": "parked",
                          "detail": "no subscription billing; fiat features wait for the payments "
                                    "system and legal review (source of truth section 11)"},
        "in_app_credit_transfers": {"state": "not_wired",
                                    "detail": "the hub has a loopback-only /api/credits/transfer, "
                                              "but no app calls it yet"},
        "cash_payments": {"state": "parked",
                          "detail": "credits are closed-loop TEST credits with no cash value; "
                                    "nothing is redeemable until the payments and legal gate opens"},
    }
    return {"status": "OK", "schema": TELEMETRY_SCHEMA, "version": VERSION, "generated_at_ms": now_ms(),
            "counters_since_ms": int(STATE.start_time * 1000),
            "counters_note": "since-start counters are in memory and reset when the daemon restarts",
            "protocols": protocols, "security": security, "finance": _finance_summary(),
            "users": users, "services": services, "capabilities": capabilities}

class BodyError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status, self.message = status, message


def read_request_body(handler, max_bytes: int) -> bytes:
    """The raw request body, from Content-Length or "Transfer-Encoding: chunked" (RFC 9112 7.1).
    No body at all -> b"". Raises BodyError(413) past max_bytes and BodyError(400) for a malformed
    length or chunk framing. Trailers after the last chunk are read and ignored."""
    te = (handler.headers.get("Transfer-Encoding") or "").strip().lower()
    if te:
        if te.split(",")[-1].strip() != "chunked":
            raise BodyError(400, f"unsupported Transfer-Encoding: {te}")
        out = bytearray()
        while True:
            line = handler.rfile.readline(1024)
            if not line.endswith(b"\n"):
                raise BodyError(400, "malformed chunk size line")
            size_txt = line.split(b";", 1)[0].strip()
            if not re.fullmatch(rb"[0-9A-Fa-f]{1,8}", size_txt):
                raise BodyError(400, "malformed chunk size")
            size = int(size_txt, 16)
            if size == 0:
                for _ in range(64):   # optional trailer fields, then the empty line
                    t = handler.rfile.readline(8192)
                    if t in (b"\r\n", b"\n", b""):
                        break
                return bytes(out)
            if len(out) + size > max_bytes:
                raise BodyError(413, f"body too large (max {max_bytes} bytes)")
            chunk = handler.rfile.read(size)
            if len(chunk) != size or handler.rfile.readline(8) not in (b"\r\n", b"\n"):
                raise BodyError(400, "truncated chunk")
            out += chunk
    raw = handler.headers.get("Content-Length")
    if raw is None or raw.strip() == "":
        return b""
    try:
        n = int(raw.strip())
    except ValueError:
        raise BodyError(400, "Content-Length is not a number")
    if n < 0:
        raise BodyError(400, "Content-Length is negative")
    if n > max_bytes:
        raise BodyError(413, f"body too large (max {max_bytes} bytes)")
    data = handler.rfile.read(n) if n else b""
    if len(data) != n:
        raise BodyError(400, "body shorter than Content-Length")
    return data


def read_json_body(handler, max_bytes: int, allow_empty: bool = False):
    """Parsed JSON body. Raises BodyError (400 empty/invalid, 413 too large)."""
    raw = read_request_body(handler, max_bytes)
    if not raw.strip():
        if allow_empty:
            return None
        raise BodyError(400, "empty request body: send a JSON object (Content-Length or chunked)")
    try:
        return json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise BodyError(400, "body must be valid UTF-8 JSON")


def _is_loopback(ip: str) -> bool:
    return ip in ("127.0.0.1", "::1", "::ffff:127.0.0.1") or ip.startswith("127.")

def remote_gate(handler, method: str, path: str) -> bool:
    """True if the request may proceed. Loopback: always (unchanged behavior). Non-loopback: only
    with remote hub enabled, an allowed path and a valid bearer token; otherwise sends 403/401."""
    if _is_loopback(handler.client_address[0]):
        # v8.20.0: "Authorization: Bearer <local token>" is accepted too, so an app whose Hub setting
        # is "Remote hub 127.0.0.1" + the token copied from Omni Node works with no app update.
        if LOCAL_TOKEN_REQUIRED and not (
                check_local_token(handler.headers.get(LOCAL_TOKEN_HEADER), STATE.local_token)
                or check_bearer(handler.headers.get("Authorization"), STATE.local_token)):
            TELEMETRY.inc("local_token_failures")
            _deny(handler, 401, "missing or invalid local token")
            return False
        TELEMETRY.inc("api_requests_loopback")
        return True
    allowed = REMOTE_POST_PATHS if method == "POST" else REMOTE_GET_PATHS
    dynamic_asset = path.startswith("/api/assets/") and bool(re.fullmatch(r"/api/assets/[0-9a-f]{64}", path))
    if not HUB_REMOTE or STATE.hub_token is None or (path not in allowed and not dynamic_asset):
        TELEMETRY.inc("api_denied_loopback_only")
        _deny(handler, 403, "loopback only")
        return False
    if not check_bearer(handler.headers.get("Authorization"), STATE.hub_token):
        TELEMETRY.inc("bearer_auth_failures")
        _deny(handler, 401, "missing or invalid bearer token")
        return False
    TELEMETRY.inc("api_requests_remote")
    return True

def _deny(handler, code: int, message: str):
    try:  # drain a small body so the client reads the answer instead of a reset
        n = min(int(handler.headers.get("Content-Length", 0) or 0), 65536)
        if n > 0:
            handler.rfile.read(n)
    except Exception:
        pass
    body = json.dumps({"status": "ERROR", "message": message}).encode("utf-8")
    handler.send_response(code)
    handler.send_header("Content-Type", "application/json")
    if code == 401:
        handler.send_header("WWW-Authenticate", 'Bearer realm="omni-hub"')
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    try:
        handler.wfile.write(body)
    except Exception:
        pass


class TelemetryHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def do_OPTIONS(self):
        # Private Network Access: a hosted https page fetching this loopback daemon only gets
        # past Chrome's preflight if the answer carries Allow-Private-Network, and only headers
        # listed here may be sent — the local token included.
        self.send_response(200)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Omni-Local-Token")
        self.send_header("Access-Control-Allow-Private-Network", "true")
        self.end_headers()

    def do_GET(self):
        path = self.path.partition("?")[0]
        if not remote_gate(self, "GET", path):
            return
        if path == "/api/v1/telemetry/node-health":
            with STATE.lock:
                now = time.time()
                STATE.active_peers = {k: v for k, v in STATE.active_peers.items() if now - v["last_seen"] < 15.0}
                peer_ips = list(STATE.active_peers.keys())
                for v in STATE.paired_live.values():      # v8.24.0: paired devices count as nearby peers
                    if now - v["last_seen"] < PAIRED_LIVE_TTL and v["host"] not in peer_ips:
                        peer_ips.append(v["host"])
                active_count = len(STATE.active_peers) + sum(
                    1 for v in STATE.paired_live.values() if now - v["last_seen"] < PAIRED_LIVE_TTL)
                uptime = round(now - STATE.start_time, 1)

            resp_data = {
                "status": "ONLINE",
                "version": VERSION,
                "node_id": STATE.node_id,
                "mesh_id": STATE.mesh_id,
                "local_ip": LOCAL_IP,
                "p2p_sync_port": P2P_SYNC_PORT,
                "active_peers": active_count,
                "peer_ips": peer_ips,
                "uptime_seconds": uptime,
                "catchup": STATE.last_catchup,
                "wan": WAN.snapshot() if WAN else None,
                "ble": {**BLE_NEARBY.snapshot(), "met": BLE_MET.snapshot()},
                "relay": relay_status() if RELAY is not None else {"enabled": False},
                "inbound_peers": sum(1 for v in list(STATE.inbound_peers.values())
                                     if now - v["last_seen"] < INBOUND_PEER_TTL),
                "quiet": quiet_status(),
                "features": list(NODE_FEATURES),
                "updates": updates_health(),
            }
            body = json.dumps(resp_data).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif path == "/api/omnimind/telemetry":
            with STATE.lock:
                fresh = STATE.omnimind_telemetry is not None and time.time() - STATE.omnimind_received_at < OMNIMIND_STALE_SECONDS
                payload = dict(STATE.omnimind_telemetry) if fresh else None
            if not payload:
                self.send_error(404, "No live OmniMind agent")
                return
            payload["age_seconds"] = round(time.time() - STATE.omnimind_received_at, 1)
            body = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except Exception:
                pass
        else:
            self.send_error(404, "Endpoint Not Found")

    def do_POST(self):
        # Loopback-only cache for the decoupled OmniMind agent (omnimind_agent_telemetry_engine.py).
        if not remote_gate(self, "POST", self.path):
            return
        if self.path != "/api/omnimind/telemetry":
            self.send_error(404, "Endpoint Not Found")
            return
        content_len = int(self.headers.get("Content-Length", 0))
        if content_len <= 0 or content_len > OMNIMIND_MAX_PAYLOAD:
            self.send_error(413, "Telemetry payload missing or too large (max 64KB)")
            return
        try:
            data = json.loads(self.rfile.read(content_len).decode("utf-8"))
            if not isinstance(data, dict):
                raise ValueError("payload must be a JSON object")
        except Exception as e:
            self.send_error(400, f"Bad Request: {e}")
            return
        with STATE.lock:
            STATE.omnimind_telemetry = data
            STATE.omnimind_received_at = time.time()
        body = b'{"status":"CACHED"}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

def _via(handler) -> str:
    return "loopback" if _is_loopback(handler.client_address[0]) else "remote_hub"


# KickBack media is deliberately not embedded in signed event payloads. The
# event carries only this SHA-256 reference; the hub stores the immutable bytes
# in its content-addressed asset cache. Mesh replication of assets remains an
# explicit follow-up, while local and remote-hub clients can already publish
# and render images without inflating the 16 KB user-event limit.
ASSET_MAX_BYTES = 4 * 1024 * 1024
ASSET_SHA_RE = re.compile(r"[0-9a-f]{64}")


def _asset_path(sha: str) -> Path:
    if not ASSET_SHA_RE.fullmatch(sha):
        raise ValueError("asset id must be a lowercase SHA-256")
    root = Path.cwd() / "assets"
    root.mkdir(parents=True, exist_ok=True)
    return root / sha


def store_asset(handler, sha: str):
    try:
        path = _asset_path(sha)
        raw = read_request_body(handler, ASSET_MAX_BYTES)
        if not raw:
            raise BodyError(400, "asset body required")
        actual = hashlib.sha256(raw).hexdigest()
        if actual != sha:
            raise BodyError(400, "asset SHA-256 does not match its content")
        if not path.exists():
            tmp = path.with_suffix(".tmp")
            tmp.write_bytes(raw)
            tmp.replace(path)
        body = json.dumps({"status": "OK", "sha256": sha, "size": len(raw)}).encode("utf-8")
        handler.send_response(201 if path.stat().st_size == len(raw) else 200)
        handler.send_header("Content-Type", "application/json")
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)
    except BodyError as e:
        if e.status == 413:
            handler.close_connection = True
        handler._send_json(e.status, {"status": "ERROR", "message": e.message})
    except Exception as e:
        handler._send_json(400, {"status": "ERROR", "message": str(e)})


def serve_asset(handler, sha: str):
    try:
        path = _asset_path(sha)
    except ValueError as e:
        handler._send_json(400, {"status": "ERROR", "message": str(e)})
        return
    if not path.exists():
        handler._send_json(404, {"status": "ERROR", "message": "asset not found"})
        return
    body = path.read_bytes()
    handler.send_response(200)
    handler.send_header("Content-Type", "application/octet-stream")
    handler.send_header("X-Omni-Asset-Sha256", sha)
    handler.send_header("Cache-Control", "public, max-age=31536000, immutable")
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


def asset_refs(payload, depth: int = 0) -> set:
    """Find content-addressed asset ids without trusting arbitrary payload values."""
    if depth > 8:
        return set()
    found = set()
    if isinstance(payload, dict):
        for key, value in payload.items():
            if key in ("image_sha256", "asset_sha256") and isinstance(value, str) and ASSET_SHA_RE.fullmatch(value):
                found.add(value)
            else:
                found.update(asset_refs(value, depth + 1))
    elif isinstance(payload, list):
        for value in payload:
            found.update(asset_refs(value, depth + 1))
    return found


def _cache_asset_bytes(sha: str, raw: bytes) -> bool:
    if not ASSET_SHA_RE.fullmatch(sha) or len(raw) > ASSET_MAX_BYTES:
        return False
    if hashlib.sha256(raw).hexdigest() != sha:
        return False
    path = _asset_path(sha)
    if not path.exists():
        tmp = path.with_suffix(".tmp")
        tmp.write_bytes(raw)
        tmp.replace(path)
    return True


def fetch_asset_from_peer(host: str, port: int, sha: str) -> bool:
    """Pull one missing asset from the peer that supplied its signed event."""
    if _asset_path(sha).exists():
        return True
    try:
        code, raw = peer_get(host, port, f"/p2p/assets/{sha}", timeout=30.0)
        return code == 200 and _cache_asset_bytes(sha, raw)
    except Exception:
        return False


def push_asset_to_peer(host: str, port: int, sha: str) -> bool:
    """Best-effort push used by live relay and catch-up's push direction."""
    try:
        path = _asset_path(sha)
        if not path.exists():
            return False
        raw = path.read_bytes()
        code, _ = peer_request(host, port, f"/p2p/assets/{sha}", raw, timeout=30.0)
        return code in (200, 201)
    except Exception:
        return False

# Routes added from v8.13.0 on: path -> fn(handler, query) / (max_bytes, fn(handler, body)).
# Same gate as every other :5000 path (remote_gate: loopback, or REMOTE_*_PATHS + bearer token).
USER_GET_ROUTES = {
    "/api/profile": lambda h, q: get_profile(q),
    "/api/profile/list": lambda h, q: list_profiles(q),
    "/api/hub/card": lambda h, q: (hub_card(), 200) if not q else ({"status": "ERROR", "message": "no parameters accepted"}, 400),
    "/api/ble/advert": lambda h, q: (ble_advert(), 200) if not q else ({"status": "ERROR", "message": "no parameters accepted"}, 400),
    "/api/radio/aware-token": lambda h, q: (aware_token(), 200) if not q else ({"status": "ERROR", "message": "no parameters accepted"}, 400),
    "/api/invites/redeem": lambda h, q: invites_redeem(q, h.client_address[0]),
    "/api/social/thread": lambda h, q: social_thread(q),
    "/api/social/counts": lambda h, q: social_counts(q),
}
USER_POST_ROUTES = {
    "/api/profile/update": (USER_EVENT_MAX_BYTES, lambda h, d: store_user_event(d, {PROFILE_ACTION: validate_profile}, _via(h))),
    "/api/contacts/verify": (8 * 1024, lambda h, d: contacts_verify(d)),
    "/api/invites/create": (8 * 1024, lambda h, d: invites_create(d)),
    "/api/social/comment": (USER_EVENT_MAX_BYTES, lambda h, d: store_user_event(d, {COMMENT_ACTION: validate_comment}, _via(h))),
    "/api/social/react": (USER_EVENT_MAX_BYTES, lambda h, d: store_user_event(d, {REACTION_ACTION: validate_reaction}, _via(h))),
    "/api/profile/social-import": (SOCIAL_IMPORT_MAX_BYTES, lambda h, d: store_user_event(
        d, {SOCIAL_IMPORT_ACTION: validate_social_import}, _via(h))),
    "/api/telemetry/app-checkin": (4 * 1024, lambda h, d: app_checkin(d)),
    "/api/ble/nearby": (4 * 1024, lambda h, d: ble_nearby_report(d)),
    "/api/ble/met": (8 * 1024, lambda h, d: ble_met_report(d)),
    "/api/ble/intro": (8 * 1024, lambda h, d: ble_intro_step(d)),             # v8.36.0, loopback only
    "/api/radio/aware-resolve": (4 * 1024, lambda h, d: aware_resolve(d)),    # v8.36.0, loopback only
    "/api/radio/aware-psk": (2 * 1024, lambda h, d: aware_psk(h, d)),        # v8.36.1, loopback + local token
}


# === LPE: Live Persona Engine hooks (v8.25.0) ======================================================
# All logic lives in Admin/omni_lpe.py, imported on the first /api/lpe/* request (stdlib only, so it
# loads under Chaquopy). Events: lpe_profile, lpe_vibe_boost, lpe_progress_claim, lpe_reputation_vote
# (person-signed, stored and relayed like profile_update) and lpe_quarantine (node-signed, not relayed,
# only ever applied by the node that signed it). Same remote_gate as every :5000 path; the person-signed
# writes and the reads are remote-allowed like /api/credits/send|balance|history, /api/lpe/quarantine is
# loopback only like /api/credits/grant. See Admin/docs/LPE_API.md.
LPE_PERSON_ACTIONS = {"lpe_profile": "/api/lpe/profile", "lpe_vibe_boost": "/api/lpe/vibe",
                      "lpe_progress_claim": "/api/lpe/progress", "lpe_reputation_vote": "/api/lpe/vote"}
LPE_NODE_ACTION = "lpe_quarantine"
LPE_ACTIONS = tuple(LPE_PERSON_ACTIONS) + (LPE_NODE_ACTION,)
LPE_GET_PATHS = ("/api/lpe/profile", "/api/lpe/plaza", "/api/lpe/reputation")
LPE_POST_PATHS = {"/api/lpe/profile": 8 * 1024, "/api/lpe/vibe": 4 * 1024, "/api/lpe/progress": 4 * 1024,
                  "/api/lpe/vote": 4 * 1024, "/api/lpe/quarantine": 2 * 1024}   # path -> max body bytes
LPE_REMOTE_POST_PATHS = ("/api/lpe/profile", "/api/lpe/vibe", "/api/lpe/progress", "/api/lpe/vote")
try:
    LPE_VIBES_PER_DAY = max(1, min(100, int(os.environ.get("OMNI_LPE_VIBES_PER_DAY", "3"))))
except ValueError:
    LPE_VIBES_PER_DAY = 3
# kiroba/Omni-Node-Daemon scripts/fetch_daemon.sh packages every module named on a line that starts
# with "import omni_..."; the import below is lazy (indented), so this string names it for the APK:
_LPE_PACKAGING_HINT = """
import omni_lpe
"""
_LPE_MODULE = None
_LPE_CACHE = {"key": None, "events": []}
_LPE_CACHE_LOCK = threading.Lock()


def lpe_module():
    global _LPE_MODULE
    if _LPE_MODULE is None:
        import omni_lpe
        _LPE_MODULE = omni_lpe
    return _LPE_MODULE


def lpe_events(db_path: Path = None) -> list:
    """Every stored LPE event whose Ed25519 signature re-verifies (any author), as dicts. Cached until
    an LPE row is added, so a GET doesn't re-verify the whole set."""
    db_path = db_path or _db_path()
    if not db_path.exists():
        return []
    marks = ",".join("?" for _ in LPE_ACTIONS)
    conn = sqlite3.connect(str(db_path))
    try:
        key = conn.execute(f"SELECT COALESCE(MAX(id), 0), COUNT(*) FROM events WHERE action IN ({marks})",
                           LPE_ACTIONS).fetchone()
        with _LPE_CACHE_LOCK:
            if _LPE_CACHE["key"] == (str(db_path), *key):
                return _LPE_CACHE["events"]
        rows = conn.execute("SELECT id, event_id, action, author_pubkey, previous_hash, timestamp, payload_json, "
                            f"signature, ts_ms FROM events WHERE action IN ({marks}) ORDER BY id ASC",
                            LPE_ACTIONS).fetchall()
    finally:
        conn.close()
    events = [e for e in (_row_to_feed_event(r) for r in rows) if e["verified"] and "ts" in e]
    with _LPE_CACHE_LOCK:
        _LPE_CACHE.update(key=(str(db_path), *key), events=events)
    return events


class _LpeCtx:
    """What omni_lpe needs from the daemon, and nothing else."""
    node_id = property(lambda self: STATE.node_id)
    vibes_per_day = property(lambda self: LPE_VIBES_PER_DAY)

    @staticmethod
    def events():
        return lpe_events()

    @staticmethod
    def now_ms():
        return now_ms()

    @staticmethod
    def seeds():
        """Pre-trusted keys: paired keys (if this daemon has them) plus the trusted-keys allowlist."""
        seeds = set(getattr(STATE, "paired_keys", None) or ())
        paired = getattr(STATE, "paired", None)          # v8.24.0 quiet mesh PairedStore, when merged
        if paired is not None and callable(getattr(paired, "keys", None)):
            try:
                seeds |= set(paired.keys())
            except Exception:
                pass
        seeds |= set(STATE.trusted_keys or ())
        return seeds or None

    @staticmethod
    def parse_signed(data, validators):
        ev = parse_user_event(data, validators)
        if ev["author_pubkey"] == STATE.node_id:
            raise ValueError("LPE person events must be signed by a person's key, not the node's")
        if not user_event_signature_ok(ev):
            raise PermissionError("bad signature: must be the author's Ed25519 signature over the canonical "
                                  "event (action, author_pubkey, payload, previous_hash, ts)")
        return ev

    @staticmethod
    def store_person(data, validators):
        return store_user_event(data, validators, "lpe")

    @staticmethod
    def store_node(action, payload):
        return process_and_store_event({"action": action, "payload": payload}, origin_peer=None, relay=False)

    @staticmethod
    def sign_profile_view(profile, reputation):
        """Daemon attestation over an LPE profile view (R-19)."""
        return sign_lpe_profile(STATE.signing_key, profile, reputation)
                          

LPE_CTX = _LpeCtx()


_FORGET_PUBKEY_RE = re.compile(r"[0-9a-f]{64}")


def lpe_forget_author(data) -> tuple:
    """Operator prune (the "burial"): permanently delete THIS node's stored LPE
    events for one author pubkey. POST /api/lpe/forget {"pubkey": "<64 hex>"}.

    Why this exists: LPE profiles are replayed from person-signed events, and a
    retraction would have to be signed by the author's own key — useless when the
    key is lost or an install is destroyed (a rotated identity leaves an orphaned
    profile no one can ever sign as again). The node operator is sovereign over
    their own store, so the prune is a local operator action, not an event.

    Safety rails:
    - Loopback only in practice: the path is registered in USER_POST_ROUTES but
      never added to REMOTE_POST_PATHS, so remote_gate refuses non-loopback
      callers, and on Android the local token is still required.
    - The target must be a full 64-hex pubkey; the node's own key is refused
      (quarantine rows are node-authored and never a prune target anyway).
    - Only this node's rows are deleted. Peers that already hold a copy keep
      theirs, and a peer can re-offer a pruned event later — a prune is a local
      burial, not a network-wide retraction.
    Returns per-action removal counts so the operator can verify the burial.
    """
    if not isinstance(data, dict):
        return {"status": "ERROR", "message": "JSON object body required"}, 400
    pk = data.get("pubkey")
    if not isinstance(pk, str) or not _FORGET_PUBKEY_RE.fullmatch(pk):
        return {"status": "ERROR", "message": "'pubkey' must be a full 64-hex author pubkey"}, 400
    if pk == STATE.node_id:
        return {"status": "ERROR", "message": "refusing to prune the node's own key"}, 400
    db_path = _db_path()
    if not db_path.exists():
        return {"status": "OK", "pubkey": pk, "removed": 0, "by_action": {}}, 200
    marks = ",".join("?" for _ in LPE_ACTIONS)
    conn = sqlite3.connect(str(db_path), timeout=10.0)
    try:
        rows = conn.execute(
            f"SELECT action, COUNT(*) FROM events WHERE action IN ({marks}) AND author_pubkey = ? "
            "GROUP BY action", (*LPE_ACTIONS, pk)).fetchall()
        by_action = {a: n for a, n in rows if n}
        removed = sum(by_action.values())
        if removed:
            conn.execute(
                f"DELETE FROM events WHERE action IN ({marks}) AND author_pubkey = ?",
                (*LPE_ACTIONS, pk))
            conn.commit()
    finally:
        conn.close()
    if removed:
        with _LPE_CACHE_LOCK:
            _LPE_CACHE.update(key=None, events=[])
    return {"status": "OK", "pubkey": pk, "removed": removed, "by_action": by_action}, 200


def _lpe_get(path):
    return lambda h, q: lpe_module().GET_ROUTES[path](LPE_CTX, q)


def _lpe_post(path):
    return lambda h, d: lpe_module().POST_ROUTES[path](LPE_CTX, d)


for _p in LPE_GET_PATHS:
    USER_GET_ROUTES[_p] = _lpe_get(_p)
for _p, _max in LPE_POST_PATHS.items():
    USER_POST_ROUTES[_p] = (_max, _lpe_post(_p))
REMOTE_GET_PATHS.update(LPE_GET_PATHS)
REMOTE_POST_PATHS.update(LPE_REMOTE_POST_PATHS)
RESERVED_USER_ACTIONS.update(LPE_PERSON_ACTIONS)
RESERVED_USER_ACTIONS[LPE_NODE_ACTION] = "/api/lpe/quarantine"
USER_POST_ROUTES["/api/lpe/forget"] = (2 * 1024, lambda h, d: lpe_forget_author(d))   # operator prune: loopback + local token only (never in REMOTE_POST_PATHS)
# === end LPE hooks ===============================================================================


# === OmniMind: world library hooks (v8.26.0) ======================================================
# All logic lives in Admin/omni_omnimind.py, imported on the first /api/omnimind/* (or
# /api/v1/omnimind/*) request (stdlib only, so it loads under Chaquopy). Events: omnimind_request,
# omnimind_signal, omnimind_flag (person-signed), omnimind_world_entry / omnimind_asset_ref /
# omnimind_review (an owner key, or this node when it is an owner or autopublishes), omnimind_proposal /
# omnimind_capability / omnimind_checkpoint (node-signed). All are stored and relayed like LPE person
# events and sync over the existing catch-up path. Same remote_gate as every :5000 path: reads and the
# person-signed writes are remote-allowed, review / approve / reject / fulfil are loopback only.
# The existing /api/omnimind/telemetry (TelemetryHandler, :9100) is untouched. See Admin/docs/OMNIMIND_WORLD.md.
OMNIMIND_PERSON_ACTIONS = {"omnimind_request": "/api/omnimind/request", "omnimind_signal": "/api/omnimind/signal",
                           "omnimind_flag": "/api/omnimind/flag", "omnimind_world_entry": "/api/omnimind/approve",
                           "omnimind_asset_ref": "/api/omnimind/approve", "omnimind_review": "/api/omnimind/reject"}
OMNIMIND_NODE_ACTIONS = ("omnimind_proposal", "omnimind_capability", "omnimind_checkpoint")
OMNIMIND_ACTIONS = tuple(OMNIMIND_PERSON_ACTIONS) + OMNIMIND_NODE_ACTIONS
OMNIMIND_GET_PATHS = ("/api/omnimind/world", "/api/omnimind/requests", "/api/omnimind/review",
                      "/api/v1/omnimind/generate-asset")
OMNIMIND_REMOTE_GET_PATHS = ("/api/omnimind/world", "/api/omnimind/requests", "/api/v1/omnimind/generate-asset")
OMNIMIND_WORLD_ITEM_PREFIX = "/api/omnimind/world/"    # + entry id, event id or asset sha256
OMNIMIND_POST_PATHS = {"/api/omnimind/request": 4 * 1024, "/api/omnimind/signal": 2 * 1024,
                       "/api/omnimind/flag": 2 * 1024, "/api/omnimind/approve": 32 * 1024,
                       "/api/omnimind/reject": 4 * 1024, "/api/omnimind/fulfil": 1024}
OMNIMIND_REMOTE_POST_PATHS = ("/api/omnimind/request", "/api/omnimind/signal", "/api/omnimind/flag")
_OMNIMIND_ITEM_RE = re.compile(r"(?:0x[0-9a-f]{64}|[0-9a-f]{64}|[a-z0-9][a-z0-9_-]{1,47})")


def _omnimind_int_env(name: str, default: int, lo: int, hi: int) -> int:
    try:
        return max(lo, min(hi, int(os.environ.get(name, str(default)))))
    except ValueError:
        return default


def _omnimind_owners() -> frozenset:
    """OMNI_OMNIMIND_OWNERS: comma-separated 64-hex keys and/or "self" (this node). Default "self".
    Anything else is ignored with a warning (never widened)."""
    owners = set()
    for part in os.environ.get("OMNI_OMNIMIND_OWNERS", "self").split(","):
        part = part.strip().lower()
        if part == "self":
            owners.add(STATE.node_id)
        elif _PUBKEY_RE.fullmatch(part):
            owners.add(part)
        elif part:
            sys.stderr.write(f"[!] OMNI_OMNIMIND_OWNERS: ignoring {part[:16]!r} (not a 64-hex key or 'self')\n")
    return frozenset(owners)


OMNIMIND_ROLE = "full" if os.environ.get("OMNI_OMNIMIND_ROLE", "").strip().lower() == "full" else "mini"
OMNIMIND_AUTOPUBLISH = os.environ.get("OMNI_OMNIMIND_AUTOPUBLISH", "").strip() == "1"   # default: review everything
OMNIMIND_LLM_URL = os.environ.get("OMNI_OMNIMIND_LLM_URL", "").strip()
if OMNIMIND_LLM_URL and not re.match(r"https?://", OMNIMIND_LLM_URL):
    sys.stderr.write("[!] OMNI_OMNIMIND_LLM_URL must start with http:// or https://; LLM backend off\n")
    OMNIMIND_LLM_URL = ""
OMNIMIND_LLM_MODEL = os.environ.get("OMNI_OMNIMIND_LLM_MODEL", "").strip() or "llama3.2"
OMNIMIND_GPU = os.environ.get("OMNI_OMNIMIND_GPU", "").strip() == "1"
OMNIMIND_OWNERS = _omnimind_owners()
# kiroba/Omni-Node-Daemon scripts/fetch_daemon.sh packages every module named on a line that starts
# with "import omni_..."; the import below is lazy (indented), so this string names it for the APK:
_OMNIMIND_PACKAGING_HINT = """
import omni_omnimind
import omni_plaza_seed
"""
_OMNIMIND_MODULE = None
_OMNIMIND_CACHE = {"key": None, "events": []}
_OMNIMIND_CACHE_LOCK = threading.Lock()


def omnimind_module():
    global _OMNIMIND_MODULE
    if _OMNIMIND_MODULE is None:
        import omni_omnimind
        _OMNIMIND_MODULE = omni_omnimind
    return _OMNIMIND_MODULE


def omnimind_events(db_path: Path = None) -> list:
    """Every stored omnimind_* event whose Ed25519 signature re-verifies, as dicts. Cached until an
    omnimind row is added (same pattern as lpe_events)."""
    db_path = db_path or _db_path()
    if not db_path.exists():
        return []
    marks = ",".join("?" for _ in OMNIMIND_ACTIONS)
    conn = sqlite3.connect(str(db_path))
    try:
        key = conn.execute(f"SELECT COALESCE(MAX(id), 0), COUNT(*) FROM events WHERE action IN ({marks})",
                           OMNIMIND_ACTIONS).fetchone()
        with _OMNIMIND_CACHE_LOCK:
            if _OMNIMIND_CACHE["key"] == (str(db_path), *key):
                return _OMNIMIND_CACHE["events"]
        rows = conn.execute("SELECT id, event_id, action, author_pubkey, previous_hash, timestamp, payload_json, "
                            f"signature, ts_ms FROM events WHERE action IN ({marks}) ORDER BY id ASC",
                            OMNIMIND_ACTIONS).fetchall()
    finally:
        conn.close()
    events = [e for e in (_row_to_feed_event(r) for r in rows) if e["verified"] and "ts" in e]
    with _OMNIMIND_CACHE_LOCK:
        _OMNIMIND_CACHE.update(key=(str(db_path), *key), events=events)
    return events


class _OmniMindCtx:
    """What omni_omnimind needs from the daemon, and nothing else."""
    node_id = property(lambda self: STATE.node_id)
    role = OMNIMIND_ROLE
    owners = OMNIMIND_OWNERS
    autopublish = OMNIMIND_AUTOPUBLISH
    llm_url = OMNIMIND_LLM_URL
    llm_model = OMNIMIND_LLM_MODEL
    llm_timeout = _omnimind_int_env("OMNI_OMNIMIND_LLM_TIMEOUT", 60, 2, 600)
    gpu = OMNIMIND_GPU
    flag_hide = _omnimind_int_env("OMNI_OMNIMIND_FLAG_HIDE", 3, 1, 1000)
    max_per_pass = _omnimind_int_env("OMNI_OMNIMIND_MAX_PER_PASS", 5, 1, 100)
    checkpoint_every = _omnimind_int_env("OMNI_OMNIMIND_CHECKPOINT_EVERY", 25, 1, 100000)
    cas_dir = os.environ.get("OMNI_OMNIMIND_CAS_DIR", "").strip() or str(Path.home() / ".omni" / "omnimind" / "cas")
    plaza_seed = os.environ.get("OMNI_PLAZA_SEED", "").strip() != "0"   # hybrid seeding auto half; =0 opts out

    @staticmethod
    def events():
        return omnimind_events()

    @staticmethod
    def now_ms():
        return now_ms()

    @staticmethod
    def parse_signed(data, validators):
        ev = parse_user_event(data, validators)
        if ev["author_pubkey"] == STATE.node_id:
            raise ValueError("OmniMind person events must be signed by a person's key, not the node's")
        if not user_event_signature_ok(ev):
            raise PermissionError("bad signature: must be the author's Ed25519 signature over the canonical "
                                  "event (action, author_pubkey, payload, previous_hash, ts)")
        return ev

    @staticmethod
    def store_person(data, validators):
        return store_user_event(data, validators, "omnimind")

    @staticmethod
    def store_node(action, payload):
        return process_and_store_event({"action": action, "payload": payload}, origin_peer=None, relay=True)


OMNIMIND_CTX = _OmniMindCtx()


def _omnimind_maybe_plaza_seed():
    """Hybrid seeding, auto half: first world read of an empty world stores the signed Plaza canon
    bundle once (Admin/omni_plaza_seed.py). Non-empty worlds are never touched; OMNI_PLAZA_SEED=0
    opts out. A seed failure never breaks the read."""
    if not OMNIMIND_CTX.plaza_seed:
        return
    try:
        import omni_plaza_seed
        omni_plaza_seed.seed_if_empty(OMNIMIND_CTX)
    except Exception as e:
        sys.stderr.write(f"[!] Plaza seed skipped: {type(e).__name__}: {e}\n")


def _omnimind_get(path):
    def handle(h, q):
        if path == "/api/omnimind/world":
            _omnimind_maybe_plaza_seed()
        return omnimind_module().GET_ROUTES[path](OMNIMIND_CTX, q)
    return handle


def _omnimind_post(path):
    return lambda h, d: omnimind_module().POST_ROUTES[path](OMNIMIND_CTX, d)


def _omnimind_world_item(h, q):
    item = urllib.parse.unquote(h.path.partition("?")[0][len(OMNIMIND_WORLD_ITEM_PREFIX):])
    return omnimind_module().get_world_item(OMNIMIND_CTX, item, q)


def _is_omnimind_world_item(path) -> bool:
    return (isinstance(path, str) and path.startswith(OMNIMIND_WORLD_ITEM_PREFIX)
            and bool(_OMNIMIND_ITEM_RE.fullmatch(path[len(OMNIMIND_WORLD_ITEM_PREFIX):])))


class _OmniMindGetRoutes(dict):
    """USER_GET_ROUTES plus one parameterised path, GET /api/omnimind/world/{id}."""
    def __contains__(self, path):
        return dict.__contains__(self, path) or _is_omnimind_world_item(path)

    def __getitem__(self, path):
        if dict.__contains__(self, path):
            return dict.__getitem__(self, path)
        if _is_omnimind_world_item(path):
            return _omnimind_world_item
        raise KeyError(path)


class _OmniMindRemoteGetPaths(set):
    """REMOTE_GET_PATHS plus GET /api/omnimind/world/{id} (a read, remote-allowed like /world)."""
    def __contains__(self, path):
        return set.__contains__(self, path) or _is_omnimind_world_item(path)


for _p in OMNIMIND_GET_PATHS:
    USER_GET_ROUTES[_p] = _omnimind_get(_p)
for _p, _max in OMNIMIND_POST_PATHS.items():
    USER_POST_ROUTES[_p] = (_max, _omnimind_post(_p))
USER_GET_ROUTES = _OmniMindGetRoutes(USER_GET_ROUTES)
REMOTE_GET_PATHS = _OmniMindRemoteGetPaths(REMOTE_GET_PATHS)
REMOTE_GET_PATHS.update(OMNIMIND_REMOTE_GET_PATHS)
REMOTE_POST_PATHS.update(OMNIMIND_REMOTE_POST_PATHS)
RESERVED_USER_ACTIONS.update(OMNIMIND_PERSON_ACTIONS)
for _a in OMNIMIND_NODE_ACTIONS:
    RESERVED_USER_ACTIONS[_a] = "(node-signed by an OmniMind full node, never via an API)"

# Human Feed Policy: generated content never enters the human social feed. Writes: any event that is not
# an omnimind_* event and carries "feed_injectable": false anywhere in its payload (or in a JSON string
# inside it) is refused, whatever the path (/api/events/append, /api/social/*, remote apps, peers).
# Reads: /api/events/feed leaves omnimind_* events and tagged payloads out unless ?type= asks for an
# omnimind_* type explicitly (tools, not the feed).
_FEED_BLOCK_RE = re.compile(r'"feed_injectable"\s*:\s*false')
KICKBACK_FRIEND_ACTION = "KICKBACK_FRIEND"
_FRIEND_STATES = {"pending", "accepted", "declined", "removed"}
_FRIEND_PUBKEY_RE = re.compile(r"[0-9a-f]{64}")


def validate_kickback_friend_event(data: dict):
    payload = data.get("payload") if isinstance(data, dict) else None
    if not isinstance(payload, dict):
        raise ValueError("friend event payload must be an object")
    required = {"schema", "target_pubkey", "state"}
    if not required.issubset(payload):
        raise ValueError("friend event requires schema, target_pubkey and state")
    if payload.get("schema") != 1:
        raise ValueError("friend event schema must be 1")
    target = payload.get("target_pubkey")
    if not isinstance(target, str) or not _FRIEND_PUBKEY_RE.fullmatch(target):
        raise ValueError("target_pubkey must be a 64-character lowercase Ed25519 public key")
    state = payload.get("state")
    if state not in _FRIEND_STATES:
        raise ValueError("friend state must be pending, accepted, declined or removed")
    author = payload.get("app_author_pubkey")
    if isinstance(author, str) and author == target:
        raise ValueError("a person cannot add themselves")

_process_and_store_event_before_omnimind = process_and_store_event
_list_feed_events_before_omnimind = list_feed_events


def feed_blocked(payload, depth: int = 0) -> bool:
    if depth > 8:
        return False
    if isinstance(payload, dict):
        if payload.get("feed_injectable") is False:
            return True
        return any(feed_blocked(v, depth + 1) for v in payload.values())
    if isinstance(payload, list):
        return any(feed_blocked(v, depth + 1) for v in payload)
    if isinstance(payload, str):
        return "feed_injectable" in payload and bool(_FEED_BLOCK_RE.search(payload))
    return False


def process_and_store_event(data: dict, origin_peer: str = None, relay: bool = True) -> tuple:
    action = str((data or {}).get("action", "USER_ACTION")).strip() if isinstance(data, dict) else ""
    if action == KICKBACK_FRIEND_ACTION:
        try:
            validate_kickback_friend_event(data)
        except ValueError as e:
            return {"status": "ERROR", "message": str(e)}, 400
    if isinstance(data, dict) and not action.startswith("omnimind_") and feed_blocked(data.get("payload")):
        TELEMETRY.inc("events_rejected_feed_policy")
        return {"status": "ERROR", "message": "Human Feed Policy: content tagged feed_injectable=false is "
                                              "generated by OmniMind and can't be posted to the human feed"}, 403
    return _process_and_store_event_before_omnimind(data, origin_peer, relay)


def _feed_generated(ev: dict) -> bool:
    return str(ev.get("action", "")).startswith("omnimind_") or feed_blocked(ev.get("payload"))


def list_feed_events(limit: int = FEED_DEFAULT_LIMIT, before: int = None, since: int = None,
                     etype: str = None, db_path: Path = None) -> dict:
    if etype and etype.startswith("omnimind_"):
        return _list_feed_events_before_omnimind(limit, before, since, etype, db_path)
    limit = max(1, min(int(limit), FEED_MAX_LIMIT))
    kept, cursor, first, page, hidden = [], before, None, None, 0
    for _ in range(50):
        page = _list_feed_events_before_omnimind(FEED_MAX_LIMIT, cursor, since, etype, db_path)
        first = first or page
        for ev in page["events"]:
            if _feed_generated(ev):
                hidden += 1
            else:
                kept.append(ev)
        if len(kept) > limit or not page["has_more"]:
            break
        cursor = page["next_before"]
    more = len(kept) > limit or bool(page and page["has_more"])
    kept = kept[:limit]
    out = dict(first or page)
    out.update(limit=limit, events=kept, count=len(kept), has_more=more,
               next_before=(kept[-1]["id"] if kept else (page or {}).get("next_before")) if more else None)
    return out


def _omnimind_worker_loop():
    """Full nodes: one fulfilment pass every OMNI_OMNIMIND_POLL_S seconds (default 30)."""
    poll = _omnimind_int_env("OMNI_OMNIMIND_POLL_S", 30, 5, 86400)
    time.sleep(_omnimind_int_env("OMNI_OMNIMIND_STARTUP_DELAY", 5, 0, 3600))
    while True:
        try:
            omnimind_module().worker_pass(OMNIMIND_CTX)
        except Exception as e:
            sys.stderr.write(f"[!] OmniMind worker pass failed: {type(e).__name__}: {e}\n")
        time.sleep(poll)


if OMNIMIND_ROLE == "full" and __name__ == "__main__":
    threading.Thread(target=_omnimind_worker_loop, name="omni-omnimind", daemon=True).start()
# === end OmniMind hooks ==========================================================================


# === Omni Node shared core hooks (v8.27.0) =======================================================
# The Node screen (status card, switches, peers, pairing, relay, internet, updates) is built once, in
# Admin/omni_node_core.py, from omni_node_words.py. Android and the desktop window call it in-process;
# these loopback routes serve the same state to tools and future shells. All three are loopback only
# (never in REMOTE_*_PATHS, so remote_gate answers 403 off-box) and need the local token when it is on.
#   GET  /api/node/ui                 -> NodeCore.ui_state() after a refresh()
#   POST /api/node/action             {"action": "...", "args": {...}} -> NodeCore.do(); "network" and
#                                     "start_at_login" belong to the app that runs the node (409 here)
#   POST /api/wan/config              {"upnp": bool}: the Internet switch (router port via UPnP), live
# kiroba/Omni-Node-Daemon scripts/fetch_daemon.sh packages every module named on a line that starts
# with "import omni_..."; the imports below are lazy (indented), so this string names them for the APK:
_NODE_CORE_PACKAGING_HINT = """
import omni_node_core
import omni_node_words
"""
_NODE_CORE = None
_NODE_CORE_LOCK = threading.Lock()
NODE_SHELL_ONLY_ACTIONS = ("network", "start_at_login")


def node_core():
    global _NODE_CORE
    with _NODE_CORE_LOCK:
        if _NODE_CORE is None:
            import omni_node_core
            _NODE_CORE = omni_node_core.NodeCore(
                env={"can_stop_node": False, "auto_update_check": False},
                client=omni_node_core.NodeClient(TELEMETRY_PORT, CONTINUITY_IPC_PORT,
                                                 token_fn=lambda: STATE.local_token))
        return _NODE_CORE


def _node_loopback(h) -> bool:
    return _is_loopback(h.client_address[0])


def node_ui(h, q):
    if not _node_loopback(h):
        return {"status": "ERROR", "message": "loopback only"}, 403
    core = node_core()
    core.refresh()
    return core.ui_state(take_toasts=False), 200     # "status" here is the status card, not "OK"


def node_action(h, d):
    if not _node_loopback(h):
        return {"status": "ERROR", "message": "loopback only"}, 403
    if not isinstance(d, dict) or not isinstance(d.get("action"), str):
        return {"status": "ERROR", "message": "body must be {\"action\": \"...\", \"args\": {...}}"}, 400
    args = d.get("args", {})
    if not isinstance(args, dict):
        return {"status": "ERROR", "message": "args must be an object"}, 400
    import omni_node_core
    if d["action"] not in omni_node_core.ACTIONS:
        return {"status": "ERROR", "message": f"unknown action; one of {', '.join(omni_node_core.ACTIONS)}"}, 400
    if d["action"] in NODE_SHELL_ONLY_ACTIONS:
        import omni_node_words
        return {"status": "ERROR", "message": omni_node_words.NETWORK_HERE_ONLY}, 409
    out = node_core().do(d["action"], args)
    return dict(out, status="OK" if out.get("ok") else "ERROR"), 200


def node_wan_config(h, d):
    if not _node_loopback(h):
        return {"status": "ERROR", "message": "loopback only"}, 403
    if not isinstance(d, dict) or not isinstance(d.get("upnp"), bool):
        return {"status": "ERROR", "message": "body must be {\"upnp\": true|false}"}, 400
    if WAN is None:
        return {"status": "ERROR", "message": "the internet check isn't running yet"}, 503
    changed = WAN.upnp_on != d["upnp"]
    WAN.upnp_on = d["upnp"]
    if changed:
        WAN.wake.set()                      # re-check now with the new setting
    return {"status": "OK", "upnp": WAN.upnp_on}, 200


USER_GET_ROUTES["/api/node/ui"] = node_ui
USER_POST_ROUTES["/api/node/action"] = (8 * 1024, node_action)
USER_POST_ROUTES["/api/wan/config"] = (1024, node_wan_config)
# === end Omni Node shared core hooks =============================================================


# === Game match results (v8.28.0) ================================================================
# POST /api/games/match stores one finished match (e.g. Plaza Brawler's MatchShare.payloadFrom, spec 5.3)
# as a signed "game_match" chain event; GET /api/games/matches lists them newest first. Three body shapes:
#   1. A bare summary {"game": "plaza_brawler", "winner": "p1", ...}: signed by THIS node (the app is
#      trusted because it passed the loopback local token or the remote-hub bearer), like a bug report.
#   2. A person-signed envelope {"action": "game_match", "author_pubkey", "previous_hash", "ts", "payload",
#      "signature"[, "event_id"]}: the player's Ed25519 signature is verified (store_user_event) and the
#      event is stored as signed, so peers see who played.
#   3. A signed result envelope {"type": <type>, "payload": {...}, "signatures": {<role>: <sig>, ...}}
#      (v8.33.2): EVERY participant's signature over the type's canonical result bytes is verified by
#      the generic SIGNED_RESULT_TYPES registry below, then the full envelope is stored as the
#      game_match payload (node-signed chain event, like shape 1) so the signatures stay auditable.
# Both relay to peers and sync over catch-up like any other event. Match results are not posts, so
# /api/events/feed leaves game_match out unless ?type=game_match asks for it. See Admin/docs/GAMES_MATCH.md.
GAME_MATCH_ACTION = "game_match"
GAME_MATCH_MAX_BYTES = 4 * 1024
GAME_MATCH_SCHEMA = 1
GAME_MATCH_DEFAULT_LIMIT = 20
_GAME_ID_RE = re.compile(r"[a-z0-9][a-z0-9_]{0,31}")          # game, mode, signs, sources
_GAME_WINNERS = ("p1", "p2", "draw")
# field -> (kind, max): "id" = _GAME_ID_RE token, "int" = 0..max, "text" = trimmed string up to max chars.
GAME_MATCH_FIELDS = {"game": ("id", 32), "mode": ("id", 32), "p1_sign": ("id", 32), "p2_sign": ("id", 32),
                     "p1_source": ("id", 32), "p2_source": ("id", 32), "winner": ("winner", 0),
                     "rounds": ("int", 99), "score": ("int", 1_000_000_000),
                     "duration_ms": ("int", 24 * 3600 * 1000), "app_version": ("text", 32),
                     "schema": ("schema", 0)}
GAME_MATCH_REQUIRED = ("game", "winner")
_GAME_LIST_ARGS = {"limit", "before", "game"}


def validate_game_match(data) -> dict:
    """The stored payload for one match summary, or ValueError. Unknown keys are refused (nothing
    unexpected is stored or gossiped); a key whose value is null is treated as absent, because Dart maps
    built from a summary carry nulls for missing fields."""
    if not isinstance(data, dict):
        raise ValueError("body must be a JSON object (a match summary)")
    unknown = set(data) - set(GAME_MATCH_FIELDS)
    if unknown:
        raise ValueError(f"unknown field(s): {', '.join(sorted(unknown))}")
    clean = {}
    for key, (kind, mx) in GAME_MATCH_FIELDS.items():
        val = data.get(key)
        if val is None:
            continue
        if kind == "id":
            if not isinstance(val, str) or not _GAME_ID_RE.fullmatch(val.strip().lower()):
                raise ValueError(f"'{key}' must be 1-32 chars of a-z 0-9 _ (starting with a letter or digit)")
            clean[key] = val.strip().lower()
        elif kind == "winner":
            if val not in _GAME_WINNERS:
                raise ValueError("'winner' must be \"p1\", \"p2\" or \"draw\"")
            clean[key] = val
        elif kind == "int":
            if isinstance(val, bool) or not isinstance(val, int) or not 0 <= val <= mx:
                raise ValueError(f"'{key}' must be an integer from 0 to {mx}")
            clean[key] = val
        elif kind == "text":
            clean[key] = _clean_text(val, key, mx)
            if not clean[key]:
                del clean[key]
        elif kind == "schema":
            if val != GAME_MATCH_SCHEMA:
                raise ValueError(f"'schema' must be {GAME_MATCH_SCHEMA}")
    for key in GAME_MATCH_REQUIRED:
        if key not in clean:
            raise ValueError(f"'{key}' is required")
    clean["schema"] = GAME_MATCH_SCHEMA
    return clean


def _game_match_validator(payload) -> dict:
    """Validator for a person-signed envelope: the payload must already be exactly the clean form, since
    the signature covers the bytes as sent (the node can't normalise them)."""
    clean = validate_game_match(payload)
    if clean != payload:
        raise ValueError("signed payload must be normalised: lowercase ids, no nulls, trimmed text, "
                         f"\"schema\": {GAME_MATCH_SCHEMA}")
    return payload


# --- Generic signed game-result envelopes (v8.33.2) -------------------------------------------------
# Shape 3 is one contract for every game, not a Brawler special case: a result envelope
# {"type": <type>, "payload": {...}, "signatures": {<role>: <128-hex sig>, ...}} where EVERY
# participant signs the same canonical bytes — the type's domain prefix + the payload serialized
# in the registration's field order. The daemon rebuilds those bytes from the validated payload
# (never from the sender's raw text, so wire key order or spacing cannot matter) and verifies
# every signature before anything is stored. A new game registers one entry here — payload
# schema + signer roles + prefix — and reuses this handler, the game_match event action and the
# matches list; no new endpoint. Field kinds: "const" (exact value), "hex" (arg = char count,
# lowercase), "pubkey", "id" (_GAME_ID_RE token), "winner", "int" (arg = max), "wins" (exactly
# two ints, arg = max each). Values are validated as sent, never normalised: the signatures
# cover them, so changing one would describe a different result.
_PVP_MATCH_FIELDS = (("v", "const", 1),
                     ("session_id", "hex", 32),
                     ("seed", "int", 2 ** 31 - 1),
                     ("host_pubkey", "pubkey", None),
                     ("guest_pubkey", "pubkey", None),
                     ("p1_sign", "id", None),
                     ("p2_sign", "id", None),
                     ("winner", "winner", None),
                     ("wins", "wins", 99),
                     ("rounds", "int", 99),
                     ("duration_ms", "int", 24 * 3600 * 1000),
                     ("final_state_hash", "hex", 64))
SIGNED_RESULT_TYPES = {
    # Plaza Brawler PvP (spec S3): both players sign "pvp-result|" + the canonical payload JSON
    # (pvpResultBytes in kiroba/Plaza-Brawler lib/net/pvp_session.dart); the host is P1.
    "pvp_match": {"game": "plaza_brawler", "prefix": b"pvp-result|", "fields": _PVP_MATCH_FIELDS,
                  "signers": (("host", "host_pubkey"), ("guest", "guest_pubkey"))},
}
_SIGNED_RESULT_FIELDS = {"type", "payload", "signatures"}


def _validate_signed_result_payload(reg: dict, payload) -> dict:
    """The payload exactly as sent, field-checked against the registration, or ValueError.
    Every registered field is required; unknown fields are refused (nothing unexpected is
    stored or gossiped)."""
    if not isinstance(payload, dict):
        raise ValueError("envelope 'payload' must be a JSON object")
    unknown = set(payload) - {name for name, _, _ in reg["fields"]}
    if unknown:
        raise ValueError(f"unknown payload field(s): {', '.join(sorted(unknown))}")
    clean = {}
    for name, kind, arg in reg["fields"]:
        val = payload.get(name)
        if val is None:
            raise ValueError(f"'{name}' is required")
        if kind == "const":
            if isinstance(val, bool) or val != arg:
                raise ValueError(f"'{name}' must be {arg}")
        elif kind == "hex":
            if not isinstance(val, str) or not re.fullmatch(r"[0-9a-f]{%d}" % arg, val):
                raise ValueError(f"'{name}' must be {arg} lowercase hex chars")
        elif kind == "pubkey":
            if not isinstance(val, str) or not _PUBKEY_RE.fullmatch(val):
                raise ValueError(f"'{name}' must be a 64-char lowercase hex Ed25519 public key")
        elif kind == "id":
            if not isinstance(val, str) or not _GAME_ID_RE.fullmatch(val):
                raise ValueError(f"'{name}' must be 1-32 chars of a-z 0-9 _ "
                                 "(starting with a letter or digit)")
        elif kind == "winner":
            if val not in _GAME_WINNERS:
                raise ValueError("'winner' must be \"p1\", \"p2\" or \"draw\"")
        elif kind == "int":
            if isinstance(val, bool) or not isinstance(val, int) or not 0 <= val <= arg:
                raise ValueError(f"'{name}' must be an integer from 0 to {arg}")
        elif kind == "wins":
            if (not isinstance(val, list) or len(val) != 2
                    or any(isinstance(w, bool) or not isinstance(w, int) or not 0 <= w <= arg
                           for w in val)):
                raise ValueError(f"'{name}' must be two integers from 0 to {arg}")
        clean[name] = val
    return clean


def signed_result_bytes(reg: dict, payload: dict) -> bytes:
    """The canonical bytes every participant signed: the type's prefix + the payload's JSON in
    the registration's field order with compact separators — byte-identical to what the
    clients sign, regardless of how the sender ordered the keys on the wire."""
    ordered = {name: payload[name] for name, _, _ in reg["fields"]}
    return reg["prefix"] + json.dumps(ordered, separators=(",", ":"),
                                      ensure_ascii=False).encode("utf-8")


def parse_signed_result(data) -> tuple:
    """(registration, clean payload, signatures) for a well-formed signed result envelope, or
    ValueError. Signature verification itself is signed_result_signatures_ok."""
    if not isinstance(data, dict):
        raise ValueError("body must be a JSON object (a signed result envelope)")
    unknown = set(data) - _SIGNED_RESULT_FIELDS
    if unknown:
        raise ValueError(f"unknown field(s): {', '.join(sorted(unknown))}")
    rtype = data.get("type")
    if not isinstance(rtype, str) or rtype not in SIGNED_RESULT_TYPES:
        raise ValueError(f"unknown signed result type: {rtype!r} (registered: "
                         f"{', '.join(sorted(SIGNED_RESULT_TYPES))})")
    reg = SIGNED_RESULT_TYPES[rtype]
    payload = _validate_signed_result_payload(reg, data.get("payload"))
    signatures = data.get("signatures")
    if not isinstance(signatures, dict):
        raise ValueError("envelope 'signatures' must be a JSON object keyed by signer role")
    unknown_roles = set(signatures) - {role for role, _ in reg["signers"]}
    if unknown_roles:
        raise ValueError(f"unknown signature role(s): {', '.join(sorted(unknown_roles))}")
    for role, _field in reg["signers"]:
        sig = signatures.get(role)
        if sig is None:
            raise ValueError(f"'signatures' is missing the '{role}' signature")
        if not isinstance(sig, str) or not _USER_SIG_RE.fullmatch(sig):
            raise ValueError(f"the '{role}' signature must be a 128-char lowercase hex "
                             "Ed25519 signature")
    keys = [payload[field] for _role, field in reg["signers"]]
    if len(set(keys)) != len(keys):
        raise ValueError("participant pubkeys must differ (a result needs distinct players)")
    return reg, payload, signatures


def signed_result_signatures_ok(reg: dict, payload: dict, signatures: dict) -> bool:
    """True only when EVERY participant's signature verifies over the canonical result bytes
    against the pubkey the payload itself names for that role."""
    data = signed_result_bytes(reg, payload)
    return all(_ed25519_ok(payload[field], signatures[role], data)
               for role, field in reg["signers"])


def store_signed_result(data) -> tuple:
    """A verified signed result envelope, stored as a game_match chain event (node-signed for
    the chain, like a bare summary) whose payload is the full envelope — payload plus every
    participant signature — so the result counts with all matches in the telemetry summary,
    relays and syncs like any other event, and stays auditable end to end."""
    try:
        reg, payload, signatures = parse_signed_result(data)
    except ValueError as e:
        return {"status": "ERROR", "message": str(e)}, 400
    if not signed_result_signatures_ok(reg, payload, signatures):
        TELEMETRY.inc("games_match_rejected_signature")
        return {"status": "ERROR", "message": "bad signature: every participant must sign the "
                                              "canonical result bytes for this type"}, 401
    envelope = {"type": data["type"], "payload": payload, "signatures": signatures}
    resp, status = process_and_store_event({"action": GAME_MATCH_ACTION, "payload": envelope},
                                           origin_peer=None, relay=True)
    if status == 200:
        TELEMETRY.inc("games_match_stored")
        resp = {"status": "SUCCESS", "event_id": resp.get("event_id"), "signed_by": "players",
                "result_type": data["type"], "ts": resp.get("ts"),
                **({"result": resp["result"]} if resp.get("result") else {})}
    return resp, status


def store_game_match(h, data) -> tuple:
    if isinstance(data, dict) and ("signatures" in data or "type" in data):
        return store_signed_result(data)
    if isinstance(data, dict) and "signature" in data:
        resp, status = store_user_event(data, {GAME_MATCH_ACTION: _game_match_validator}, _via(h))
        signed_by = "player"
    else:
        try:
            payload = validate_game_match(data)
        except ValueError as e:
            return {"status": "ERROR", "message": str(e)}, 400
        resp, status = process_and_store_event({"action": GAME_MATCH_ACTION, "payload": payload},
                                               origin_peer=None, relay=True)
        signed_by = "node"
    if status == 200:
        TELEMETRY.inc("games_match_stored")
        resp = {"status": "SUCCESS", "event_id": resp.get("event_id"), "signed_by": signed_by,
                "ts": resp.get("ts"), **({"result": resp["result"]} if resp.get("result") else {})}
    return resp, status


def list_game_matches(h, query) -> tuple:
    try:
        params = _query_args(query, _GAME_LIST_ARGS)
        limit = _feed_int(params, "limit")
        limit = GAME_MATCH_DEFAULT_LIMIT if limit is None else max(1, min(limit, FEED_MAX_LIMIT))
        before = _feed_int(params, "before")
        game = params["game"][-1].strip().lower() if params.get("game") else None
        if game is not None and not _GAME_ID_RE.fullmatch(game):
            raise ValueError("'game' must be 1-32 chars of a-z 0-9 _")
    except ValueError as e:
        return {"status": "ERROR", "message": str(e)}, 400
    matches, cursor, more = [], before, False
    for _ in range(50):          # skip invalid / unverified / other-game rows without short pages
        page = _list_feed_events_before_omnimind(FEED_MAX_LIMIT, cursor, None, GAME_MATCH_ACTION)
        for ev in page["events"]:
            raw = ev["payload"]
            signed_by = "node" if ev["author_pubkey"] == STATE.node_id else "other"
            if isinstance(raw, dict) and raw.get("type") in SIGNED_RESULT_TYPES:
                # A stored signed result envelope: re-verify every participant signature on
                # read — a peer can relay anything, so an envelope this node cannot verify
                # is ignored here exactly like an invalid summary.
                try:
                    reg, payload, sigs = parse_signed_result(raw)
                except ValueError:
                    continue
                if not signed_result_signatures_ok(reg, payload, sigs):
                    continue
                match = {"game": reg["game"], "result_type": raw["type"], **payload}
                signed_by = "players"
            else:
                try:
                    match = validate_game_match(raw)
                except ValueError:
                    continue         # a peer can relay anything; invalid ones are ignored on read
            if not ev["verified"] or (game and match["game"] != game):
                continue
            matches.append({"id": ev["id"], "event_id": ev["event_id"], "ts_ms": ev["ts_ms"],
                            "author_pubkey": ev["author_pubkey"],
                            "signed_by": signed_by,
                            "origin": ev["origin"], "verified": True, "match": match})
        if len(matches) > limit or not page["has_more"]:
            more = len(matches) > limit or page["has_more"]
            break
        cursor = page["next_before"]
    matches = matches[:limit]
    return {"status": "OK", "node_id": STATE.node_id, "version": VERSION, "limit": limit,
            "count": len(matches), "has_more": bool(more),
            "next_before": matches[-1]["id"] if more and matches else None, "matches": matches}, 200


_list_feed_events_before_games = list_feed_events
_feed_generated_before_games = _feed_generated


def _feed_generated(ev: dict) -> bool:
    return ev.get("action") == GAME_MATCH_ACTION or _feed_generated_before_games(ev)


def list_feed_events(limit: int = FEED_DEFAULT_LIMIT, before: int = None, since: int = None,
                     etype: str = None, db_path: Path = None) -> dict:
    if etype == GAME_MATCH_ACTION:
        return _list_feed_events_before_omnimind(limit, before, since, etype, db_path)
    return _list_feed_events_before_games(limit, before, since, etype, db_path)


USER_POST_ROUTES["/api/games/match"] = (GAME_MATCH_MAX_BYTES, store_game_match)
USER_GET_ROUTES["/api/games/matches"] = list_game_matches
REMOTE_POST_PATHS.add("/api/games/match")
REMOTE_GET_PATHS.add("/api/games/matches")
RESERVED_USER_ACTIONS[GAME_MATCH_ACTION] = "/api/games/match"
NODE_FEATURES.append("games_match")
# === end game match hooks ========================================================================

# === v8.30.0: peer-to-peer update cache (Admin/omni_updates.py, docs Admin/docs/PEER_UPDATES.md) ===========
# Loopback :5000 /api/updates/{manifest,file/<sha256>,status}: the newest verified manifest among the cache,
# paired peers and GitHub, and release files from the cache, else a paired peer, else the manifest's GitHub
# URL (hash-verified before caching). :5005 /p2p/updates/{manifest,file/<sha256>} serve the cache only, and
# only inside a signed quiet-mesh session (paired devices); strangers get the usual silence.
UPDATES_LOCK = threading.Lock()
_UPDATES = None
_UPDATES_CFG = None
UPDATES_RUN = {"last_github": 0.0, "last_peers": 0.0, "sources_tried": [], "last_refresh": None,
               "config_error": None}
_UPDATES_REFRESH_LOCK = threading.Lock()
UPDATE_STREAM_WAIT_S = 40.0      # how long a loopback file request waits for the first byte of a fetch


def updates_cfg() -> dict:
    global _UPDATES_CFG
    if _UPDATES_CFG is None:
        try:
            _UPDATES_CFG = upd.settings()
        except ValueError as e:
            print(f"[!] Peer updates off: {e}", flush=True)
            UPDATES_RUN["config_error"] = str(e)
            _UPDATES_CFG = {"mode": "off"}
    return _UPDATES_CFG


def updates_cache():
    """The UpdateCache, created on first use; None when OMNI_UPDATES=off."""
    global _UPDATES
    cfg = updates_cfg()
    if cfg["mode"] == "off":
        return None
    with UPDATES_LOCK:
        if _UPDATES is None:
            _UPDATES = upd.UpdateCache(cfg["cache_dir"], cfg["cap_bytes"], cfg["pubkey"],
                                       cfg["allow_unsigned"], cfg["apps"])
    return _UPDATES


def peer_get_open(host: str, port: int, path: str, headers: dict = None, timeout: float = 15.0):
    """GET on a paired peer's :5005 inside our signed session (quiet mode only). Returns the open
    http.client response (caller reads and closes it). One fresh handshake if the peer dropped the session."""
    if not quiet_active():
        raise PeerUnavailable("update sharing needs a paired device (quiet mesh)")
    for attempt in (0, 1):
        s = client_session(host, port, force=attempt == 1)
        with s["lock"]:
            s["ctr"] += 1
            ctr = s["ctr"]
        hdr = qm.session_header(s["sk"], s["sid"], ctr, "GET", path, b"")
        conn = http.client.HTTPConnection(str(host).strip("[]"), int(port), timeout=timeout)
        try:
            conn.request("GET", path, headers={qm.SESSION_HEADER: hdr, "User-Agent": "omni-daemon-updates/1",
                                               **(headers or {})})
            resp = conn.getresponse()
            resp._omni_conn = conn
            if s.get("paired"):
                with STATE.lock:
                    live = STATE.paired_live.get(s["peer"])
                    if live:
                        live["last_seen"] = time.time()
            return resp
        except (OSError, http.client.HTTPException):
            conn.close()
            with STATE.lock:
                if STATE.sessions_cli.get((host, int(port))) is s:
                    STATE.sessions_cli.pop((host, int(port)), None)
            if attempt == 1:
                raise
    raise PeerUnavailable("unreachable")


def update_peers() -> list:
    """Paired devices to ask: where they were last seen live, else their last known address."""
    return paired_dial_targets() if quiet_active() else []


def _peer_manifest(host: str, port: int, timeout: float) -> dict:
    resp = peer_get_open(host, port, "/p2p/updates/manifest", timeout=timeout)
    try:
        if resp.status != 200:
            raise OSError(f"HTTP {resp.status}")
        raw = resp.read(upd.MANIFEST_MAX_BYTES + 1)
    finally:
        upd._close(resp)
    return upd.parse_manifest_bytes(raw)


def _github_manifest(cfg: dict) -> dict:
    req = urllib.request.Request(cfg["manifest_url"], headers={"User-Agent": "omni-daemon-updates/1"})
    with urllib.request.build_opener().open(req, timeout=cfg["timeout_s"]) as r:
        return upd.parse_manifest_bytes(r.read(upd.MANIFEST_MAX_BYTES + 1))


def _offer(cache, m: dict, source: str) -> dict:
    try:
        result = cache.offer_manifest(m, source)
        return {"source": source, "result": result, "build": m.get("build")}
    except upd.ManifestError as e:
        TELEMETRY.inc("updates_manifest_rejected")
        cache.last_error = f"{source}: {e}"
        return {"source": source, "result": "rejected", "build": m.get("build") if isinstance(m, dict) else None,
                "detail": str(e)}


def updates_refresh(force: bool = False) -> list:
    """Asks paired peers (every OMNI_UPDATE_PEER_INTERVAL_S) and GitHub (every OMNI_UPDATE_GITHUB_INTERVAL_MIN)
    for their manifest; the cache keeps the newest one that verifies. Returns what was tried."""
    cache, cfg = updates_cache(), updates_cfg()
    if cache is None:
        return []
    with _UPDATES_REFRESH_LOCK:
        tried, now = [], time.time()
        if force or now - UPDATES_RUN["last_peers"] >= cfg["peer_interval_s"]:
            UPDATES_RUN["last_peers"] = now
            results, lock = [], threading.Lock()

            def ask(host, port):
                src = f"peer {host}:{port}"
                try:
                    r = _offer(cache, _peer_manifest(host, port, min(cfg["timeout_s"], 8.0)), src)
                except upd.ManifestError as e:
                    r = {"source": src, "result": "rejected", "detail": str(e)}
                except Exception as e:  # noqa: BLE001
                    r = {"source": src, "result": "unreachable", "detail": f"{type(e).__name__}: {e}"}
                with lock:
                    results.append(r)
            threads = [threading.Thread(target=ask, args=hp, daemon=True) for hp in update_peers()[:16]]
            for t in threads:
                t.start()
            for t in threads:
                t.join(12.0)
            tried.extend(results)
        if not upd.network_allows_download(cfg["wifi_only"]):
            tried.append({"source": "github", "result": "skipped (Wi-Fi only)"})
        elif force or now - UPDATES_RUN["last_github"] >= cfg["github_interval_s"]:
            UPDATES_RUN["last_github"] = now
            try:
                tried.append(_offer(cache, _github_manifest(cfg), "github"))
            except Exception as e:  # noqa: BLE001
                cache.last_error = f"github: {type(e).__name__}: {e}"
                tried.append({"source": "github", "result": "unreachable", "detail": f"{type(e).__name__}: {e}"})
        else:
            tried.append({"source": "github", "result": "skipped",
                          "detail": f"checked {int(now - UPDATES_RUN['last_github'])} s ago"})
        UPDATES_RUN["sources_tried"] = tried
        UPDATES_RUN["last_refresh"] = int(now)
        return tried


def update_file_sources(sha: str, cache, cfg: dict, manifest: dict) -> list:
    """[(name, open_fn)]: paired peers first, then the manifest's GitHub URL."""
    out = []
    for host, port in update_peers()[:8]:
        def open_fn(start, host=host, port=port):
            return peer_get_open(host, port, f"/p2p/updates/file/{sha}",
                                 {"Range": f"bytes={start}-"} if start else {}, timeout=cfg["timeout_s"])
        out.append((f"peer {host}:{port}", open_fn))
    url = upd.manifest_url_for(manifest, sha)
    if url and upd.network_allows_download(cfg["wifi_only"]):
        out.append(("github", upd.url_opener(url, cfg["timeout_s"])))
    return out


def _wait_done(job, timeout: float) -> bool:
    deadline = time.time() + timeout
    with job.cond:
        while not job.done:
            left = deadline - time.time()
            if left <= 0:
                return False
            job.cond.wait(min(left, 1.0))
    return True


def serve_update_file(h, sha: str):
    """Loopback GET /api/updates/file/<sha>: cache, else a paired peer, else GitHub (streamed while it
    downloads; the bytes are cached only once they hash to sha). Range supported."""
    cache, cfg = updates_cache(), updates_cfg()
    rng = h.headers.get("Range")
    if cache.has(sha):
        cache.touch(sha)
        TELEMETRY.inc("updates_file_cache_hits")
        upd.send_file(h, cache.path_for(sha), rng, extra={"X-Omni-Update-Source": "cache"})
        return
    with cache.lock:
        manifest = cache.manifest
    if sha not in upd.manifest_hashes(manifest):
        h._send_json(404, {"status": "ERROR", "message": "not cached and not listed in the current verified manifest"})
        return
    sources = update_file_sources(sha, cache, cfg, manifest)
    if not sources:
        h._send_json(503, {"status": "ERROR", "message": "no source: no paired peer and GitHub is not allowed now"})
        return
    job = cache.job_for(sha, sources)
    TELEMETRY.inc("updates_file_fetches")
    if not cache.wait_started(job, UPDATE_STREAM_WAIT_S):
        h._send_json(504, {"status": "ERROR", "message": "still connecting to a source; try again"})
        return
    want = None
    with job.cond:
        total, done, ok = job.total, job.done, job.ok
    if rng:
        try:
            want = upd.parse_range(rng, total) if total else "wait"
        except ValueError:
            want = "wait"
        if want == "wait" or (want and want[1] != total - 1):
            _wait_done(job, 600.0)          # odd range: finish first, then serve it from the cache
            with job.cond:
                done, ok = job.done, job.ok
    if done:
        if ok and cache.has(sha):
            upd.send_file(h, cache.path_for(sha), rng, extra={"X-Omni-Update-Source": job.source or "cache"})
        else:
            h._send_json(502, {"status": "ERROR", "message": job.error or "download failed", "tried": job.tried})
        return
    start = want[0] if isinstance(want, tuple) else 0
    h.send_response(206 if start else 200)
    h.send_header("Content-Type", "application/octet-stream")
    h.send_header("Accept-Ranges", "bytes")
    h.send_header("X-Omni-Update-Source", job.source or "")
    h.send_header("Cache-Control", "no-store")
    if total is not None:
        h.send_header("Content-Length", str(total - start))
        if start:
            h.send_header("Content-Range", f"bytes {start}-{total - 1}/{total}")
    h.end_headers()
    h.close_connection = True
    try:
        cache.stream_job(job, start, h.wfile.write)
    except OSError:
        TELEMETRY.inc("updates_stream_aborted")      # client sees a short body; its own SHA-256 check fails


def updates_health() -> dict:
    cfg = updates_cfg()
    if cfg["mode"] == "off":
        return {"enabled": False, "mode": "off", "config_error": UPDATES_RUN["config_error"]}
    cache = updates_cache()
    mv = cache.manifest_view()
    ents = cache.entries()
    return {"enabled": True, "mode": cfg["mode"], "manifest_build": mv["build"] if mv else None,
            "manifest_tag": mv["tag"] if mv else None, "manifest_source": mv.get("source") if mv else None,
            "trust": mv.get("trust") if mv else None, "cache_bytes": sum(e["size"] for e in ents),
            "cache_files": len(ents), "cap_bytes": cache.cap, "downloads": len(cache.downloads()),
            "last_error": cache.last_error}


def updates_status() -> dict:
    cfg = updates_cfg()
    if cfg["mode"] == "off":
        return {"status": "OK", "enabled": False, "mode": "off", "config_error": UPDATES_RUN["config_error"]}
    cache = updates_cache()
    prot = cache.protected()
    files = sorted(({**e, "apps": prot.get(e["sha256"], [])} for e in cache.entries()),
                   key=lambda e: -e["last_used"])
    return {"status": "OK", "enabled": True, "mode": cfg["mode"], "cache_dir": str(cache.root),
            "cache_bytes": sum(e["size"] for e in files), "cap_bytes": cache.cap, "files": files,
            "manifest": cache.manifest_view(), "pinned_pubkey": cfg["pubkey"],
            "allow_unsigned": cfg["allow_unsigned"], "wifi_only": cfg["wifi_only"],
            "sources_tried": UPDATES_RUN["sources_tried"], "last_refresh": UPDATES_RUN["last_refresh"],
            "downloads": cache.downloads(), "paired_peers": len(update_peers()), "last_error": cache.last_error}


def handle_updates_api(h, path: str, query: str):
    """Loopback /api/updates/*. remote_gate already ran (local token); these are never remote-hub paths."""
    if not _is_loopback(h.client_address[0]):
        _deny(h, 403, "loopback only")
        return
    if path == "/api/updates/status":
        h._send_json(200, updates_status())
        return
    cache = updates_cache()
    if cache is None:
        h._send_json(409, {"status": "ERROR", "message": "updates are off (OMNI_UPDATES=off)"})
        return
    if path == "/api/updates/manifest":
        params = urllib.parse.parse_qs(query or "")
        tried = updates_refresh(force=(params.get("refresh") or [""])[-1] in ("1", "true", "yes"))
        with cache.lock:
            m, meta = cache.manifest, dict(cache.meta)
        if m is None:
            h._send_json(404, {"status": "ERROR", "message": "no verified update manifest yet", "sources_tried": tried})
            return
        body = json.dumps(m, indent=2).encode("utf-8")   # exactly the signed manifest: apps can re-verify it
        h.send_response(200)
        h.send_header("Content-Type", "application/json")
        h.send_header("Cache-Control", "no-store")
        h.send_header("X-Omni-Update-Source", str(meta.get("source", "")))
        h.send_header("X-Omni-Update-Trust", str(meta.get("trust", "")))
        h.send_header("Content-Length", str(len(body)))
        h.end_headers()
        h.wfile.write(body)
        return
    if path.startswith("/api/updates/file/"):
        sha = path[len("/api/updates/file/"):].lower()
        if not upd.SHA_RE.fullmatch(sha):
            h._send_json(400, {"status": "ERROR", "message": "file id must be a 64-hex sha256"})
            return
        try:
            serve_update_file(h, sha)
        except (BrokenPipeError, ConnectionResetError):
            pass
        return
    h._send_json(404, {"status": "ERROR", "message": "unknown /api/updates path"})


def answer_p2p_update_get(h, path: str):
    """:5005 GET /p2p/updates/* for a request that already proved a signed session. Cache only:
    a node never fetches onward for a peer."""
    cache = updates_cache()
    if cache is None:
        h._json_reply(404, {"status": "ERROR", "message": "updates are off"})
        return
    if path == "/p2p/updates/manifest":
        with cache.lock:
            m = cache.manifest
        if m is None:
            h._json_reply(404, {"status": "ERROR", "message": "no manifest"})
            return
        TELEMETRY.inc("updates_served_manifest")
        h._json_reply(200, m)
        return
    if path.startswith("/p2p/updates/file/"):
        sha = path[len("/p2p/updates/file/"):].lower()
        if not upd.SHA_RE.fullmatch(sha) or not cache.has(sha):
            h._json_reply(404, {"status": "ERROR", "message": "not in this node's update cache"})
            return
        cache.touch(sha)
        TELEMETRY.inc("updates_served_file")
        try:
            upd.send_file(h, cache.path_for(sha), h.headers.get("Range"))
        except (BrokenPipeError, ConnectionResetError):
            pass
        return
    h._json_reply(404, {"status": "ERROR", "message": "unknown /p2p/updates path"})


NODE_FEATURES.append("peer_updates")
# === end peer update cache =======================================================================


# === Encounters (v8.29.0) ========================================================================
# "StreetPass"-style encounters over the EXISTING LAN path (UDP beacons + :5005). Opt-in, default OFF.
#   * While on, every open UDP beacon carries "enc": a random 128-bit id that rotates every
#     OMNI_ENCOUNTER_ROTATE_S (default 900 s). It is secrets.token_hex, NOT derived from any key, so two
#     ids can't be linked to each other or to the node. (The beacon still carries node_id: existing
#     discovery, the trusted-keys allowlist and beacon signatures need it. See Admin/docs/ENCOUNTERS.md.)
#   * Hearing a same-mesh, accepted beacon with "enc" starts a handshake on the peer's :5005
#     POST /p2p/encounter. Each side proves its encounter-card key (a separate Ed25519 key, never the
#     node key). The display-name card travels only to a side that doesn't know us yet (first meeting).
#   * Stored locally only (~/.omni/encounters.json, owner-only): the card, first/last met (ms), meet count.
#     No IP, port, location, device model, phone number or contact is stored. Never a chain event, never
#     gossiped onward, never in /api/events/feed or catch-up.
#   * Swarm healing: after a handshake, a targeted negentropy catch-up with that peer, at most once per
#     peer per OMNI_ENCOUNTER_CATCHUP_GAP_S (default 300 s). Feed updates keep flowing through gossip.
# Loopback API on :5000 (loopback + local token when OMNI_LOCAL_TOKEN=1; never remote hub):
#   GET /api/encounters, POST /api/encounters/settings, DELETE /api/encounters/<id>, DELETE /api/encounters
import unicodedata

ENCOUNTER_SCHEMA = 1
ENCOUNTER_NAME_MAX = 32
ENCOUNTER_CARD_FIELDS = {"schema", "display_name", "card_pubkey", "ts", "sig"}
ENCOUNTER_HELLO_FIELDS = {"card_pubkey", "ts", "sig"}
ENCOUNTER_CARD_DOMAIN = b"OMNI_ENCOUNTER_CARD_V1\n"
ENCOUNTER_HELLO_DOMAIN = b"OMNI_ENCOUNTER_HELLO_V1\n"
ENCOUNTER_HELLO_WINDOW_MS = 5 * 60 * 1000
ENCOUNTER_CARD_FUTURE_MS = 10 * 60 * 1000
ENCOUNTER_BODY_MAX = 8 * 1024
ENCOUNTER_MAX_RECORDS = 5000
ENCOUNTER_ROTATE_S = max(1.0, _env_float("OMNI_ENCOUNTER_ROTATE_S", 900.0))
ENCOUNTER_CATCHUP_GAP_S = max(0.0, _env_float("OMNI_ENCOUNTER_CATCHUP_GAP_S", 300.0))
ENCOUNTER_RETRY_S = max(0.5, _env_float("OMNI_ENCOUNTER_RETRY_S", 60.0))
ENCOUNTER_MEET_GAP_S = max(0.0, _env_float("OMNI_ENCOUNTER_MEET_GAP_S", 1800.0))
ENCOUNTER_STORE_ENV = "OMNI_ENCOUNTERS_FILE"
_ENC_ID_RE = re.compile(r"[0-9a-f]{32}")
_ENC_RECORD_ID_RE = re.compile(r"[0-9a-f]{16}")
_OPEN_BEACON_TARGETS_ENV = "OMNI_OPEN_BEACON_TARGETS"   # extra unicast targets for OPEN beacons (labs, tests)


def open_beacon_targets() -> list:
    try:
        return qm.parse_targets(os.environ.get(_OPEN_BEACON_TARGETS_ENV, ""))
    except ValueError:
        return []


OPEN_BEACON_TARGETS = open_beacon_targets()


def sanitize_display_name(value) -> str:
    """NFC, control/format/private-use chars dropped, whitespace collapsed, 1-32 chars. No email address
    or phone-number-like text (a display name is the only identifying thing an encounter may carry)."""
    if not isinstance(value, str):
        raise ValueError("display_name must be a string")
    s = unicodedata.normalize("NFC", value)
    s = "".join(ch for ch in s if unicodedata.category(ch) not in ("Cc", "Cf", "Co", "Cs", "Cn")
                or ch in "\t\n\r")
    s = " ".join(s.split())
    if not s:
        raise ValueError("display_name is empty")
    if len(s) > ENCOUNTER_NAME_MAX:
        raise ValueError(f"display_name must be at most {ENCOUNTER_NAME_MAX} characters")
    if "@" in s or sum(ch.isdigit() for ch in s) >= 7:
        raise ValueError("display_name can't contain an email address or a phone number")
    return s


def encounter_record_id(card_pubkey: str) -> str:
    return hashlib.sha256(b"omni-encounter-id\n" + card_pubkey.encode("ascii")).hexdigest()[:16]


def encounter_card_bytes(card: dict) -> bytes:
    body = {k: card[k] for k in ("schema", "display_name", "card_pubkey", "ts")}
    return ENCOUNTER_CARD_DOMAIN + json.dumps(body, sort_keys=True, separators=(",", ":"),
                                              ensure_ascii=False).encode("utf-8")


def encounter_hello_bytes(card_pubkey: str, mesh: str, ts: int, bind: str) -> bytes:
    """bind = the server's current beacon enc id (client hello) or the client's card key (server hello),
    so a captured hello can't be replayed to another node."""
    return ENCOUNTER_HELLO_DOMAIN + json.dumps({"card_pubkey": card_pubkey, "mesh": mesh, "ts": ts, "bind": bind},
                                               sort_keys=True, separators=(",", ":")).encode("utf-8")


def verify_encounter_card(card, now: int = None) -> dict:
    """A peer's card, exactly {schema, display_name, card_pubkey, ts, sig}, or ValueError."""
    if not isinstance(card, dict) or set(card) != ENCOUNTER_CARD_FIELDS:
        raise ValueError("card must be exactly {schema, display_name, card_pubkey, ts, sig}")
    if card["schema"] != ENCOUNTER_SCHEMA:
        raise ValueError("unsupported card schema")
    pk, ts = card["card_pubkey"], card["ts"]
    if not isinstance(pk, str) or not _PUBKEY_RE.fullmatch(pk):
        raise ValueError("card_pubkey must be 64 lowercase hex")
    if isinstance(ts, bool) or not isinstance(ts, int) or ts <= 0:
        raise ValueError("card ts must be integer ms")
    if ts > (now or now_ms()) + ENCOUNTER_CARD_FUTURE_MS:
        raise ValueError("card ts is in the future")
    name = card["display_name"]
    if sanitize_display_name(name) != name:
        raise ValueError("card display_name is not in sanitized form")
    if not isinstance(card["sig"], str) or not _ed25519_ok(pk, card["sig"], encounter_card_bytes(card)):
        raise ValueError("bad card signature")
    return dict(card)


class EncounterStore:
    """Settings + met cards in one owner-only JSON file. Memory-only: rotating ids, handshake and
    healing rate limits (those hold peer addresses, which are never written to disk)."""

    def __init__(self, path: Path, key_path: Path):
        self.path, self.key_path = path, key_path
        self.lock = threading.RLock()
        self.enabled, self.display_name, self.records = False, "", {}
        self._key = None
        self.enc_id, self.enc_prev, self.enc_at = secrets.token_hex(16), None, time.time()
        self.attempts = {}     # (host, port) -> last handshake attempt (memory only)
        self.done = {}         # peer enc id -> handshake finished at (memory only)
        self.heal_last = {}    # (host, port) -> last targeted catch-up (memory only)
        self.heal = {"runs": 0, "rate_limited": 0, "last_at": None, "last_stored": 0, "last_pushed": 0,
                     "last_ok": None}
        self.handshakes = {"ok": 0, "failed": 0, "cards_received": 0}
        self._load()

    # -- persistence
    def _load(self):
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        if not isinstance(data, dict):
            return
        self.enabled = data.get("enabled") is True
        try:
            self.display_name = sanitize_display_name(data.get("display_name") or "")
        except ValueError:
            self.display_name, self.enabled = "", False
        for rec in (data.get("encounters") or []):
            try:
                card = verify_encounter_card(rec["card"])
                rid = encounter_record_id(card["card_pubkey"])
                self.records[rid] = {"id": rid, "card": card, "first_met": int(rec["first_met"]),
                                     "last_met": int(rec["last_met"]), "meet_count": max(1, int(rec["meet_count"]))}
            except (KeyError, TypeError, ValueError):
                continue

    def _save(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        recs = sorted(self.records.values(), key=lambda r: r["first_met"])
        data = {"schema": ENCOUNTER_SCHEMA, "enabled": self.enabled, "display_name": self.display_name,
                "encounters": [{k: r[k] for k in ("card", "first_met", "last_met", "meet_count")} for r in recs]}
        tmp = self.path.with_name(self.path.name + ".tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
        try:
            restrict_to_owner(tmp)
        except Exception:
            pass
        os.replace(tmp, self.path)

    # -- own card
    def key(self):
        if self._key is None:
            self._key = load_or_create_key(self.key_path)
        return self._key

    def pubkey(self) -> str:
        return pubkey_hex(self.key())

    def my_card(self) -> dict:
        card = {"schema": ENCOUNTER_SCHEMA, "display_name": self.display_name, "card_pubkey": self.pubkey(),
                "ts": now_ms()}
        card["sig"] = self.key().sign(encounter_card_bytes(card)).hex()
        return card

    def my_hello(self, bind: str) -> dict:
        ts = now_ms()
        pk = self.pubkey()
        return {"card_pubkey": pk, "ts": ts,
                "sig": self.key().sign(encounter_hello_bytes(pk, STATE.mesh_id, ts, bind)).hex()}

    # -- rotating beacon id
    def beacon_id(self, now: float = None) -> str:
        now = time.time() if now is None else now
        with self.lock:
            if now - self.enc_at >= ENCOUNTER_ROTATE_S:
                self.enc_prev, self.enc_id, self.enc_at = self.enc_id, secrets.token_hex(16), now
            return self.enc_id

    def is_my_beacon_id(self, enc) -> bool:
        with self.lock:
            return isinstance(enc, str) and enc in (self.enc_id, self.enc_prev)

    # -- records
    def knows(self, card_pubkey: str) -> bool:
        with self.lock:
            return encounter_record_id(card_pubkey) in self.records

    def met(self, card_pubkey: str, card: dict = None) -> dict:
        """Record a meeting: a new card (first meeting) or a bump of a known one. Returns the record."""
        now = now_ms()
        rid = encounter_record_id(card_pubkey)
        with self.lock:
            rec = self.records.get(rid)
            if rec is None:
                if card is None:
                    return None
                if len(self.records) >= ENCOUNTER_MAX_RECORDS:
                    oldest = min(self.records.values(), key=lambda r: r["last_met"])
                    self.records.pop(oldest["id"], None)
                rec = {"id": rid, "card": card, "first_met": now, "last_met": now, "meet_count": 1}
                self.records[rid] = rec
                self.handshakes["cards_received"] += 1
            else:
                if card is not None and card["ts"] > rec["card"]["ts"]:
                    rec["card"] = card              # they renamed themselves
                if now - rec["last_met"] >= ENCOUNTER_MEET_GAP_S * 1000:
                    rec["meet_count"] += 1          # a new meeting, not the same one still going on
                rec["last_met"] = now
            self._save()
            return dict(rec)

    def view(self) -> list:
        with self.lock:
            recs = sorted(self.records.values(), key=lambda r: -r["last_met"])
            return [{"id": r["id"], "display_name": r["card"]["display_name"], "card_pubkey": r["card"]["card_pubkey"],
                     "first_met": r["first_met"], "last_met": r["last_met"], "meet_count": r["meet_count"]}
                    for r in recs]

    def forget(self, rid: str = None) -> int:
        with self.lock:
            if rid is None:
                n = len(self.records)
                self.records.clear()
            else:
                n = 1 if self.records.pop(rid, None) else 0
            self.done.clear()
            self._save()
            return n

    def settings(self, data) -> tuple:
        if not isinstance(data, dict) or not data or set(data) - {"enabled", "display_name"}:
            return {"status": "ERROR", "message": "body must be {\"enabled\": bool, \"display_name\": str}"}, 400
        with self.lock:
            name = self.display_name
            if "display_name" in data:
                try:
                    name = sanitize_display_name(data["display_name"])
                except ValueError as e:
                    return {"status": "ERROR", "message": str(e)}, 400
            enabled = self.enabled
            if "enabled" in data:
                if not isinstance(data["enabled"], bool):
                    return {"status": "ERROR", "message": "'enabled' must be true or false"}, 400
                enabled = data["enabled"]
            if enabled and not name:
                return {"status": "ERROR", "message": "set a display_name before turning encounters on"}, 400
            self.enabled, self.display_name = enabled, name
            if not enabled:
                self.done.clear()
                try:
                    BLE_ENC.clear()     # v8.35.0: Bluetooth sightings go with it
                except NameError:
                    pass
            self._save()
            return {"status": "OK", "enabled": self.enabled, "display_name": self.display_name}, 200

    def try_start(self, addr: tuple, enc: str, force: bool) -> bool:
        """Rate-limit handshakes per address; skip a peer enc id we already finished with."""
        now = time.time()
        with self.lock:
            if not force and enc in self.done and now - self.done[enc] < 2 * ENCOUNTER_ROTATE_S + 60:
                return False
            if now - self.attempts.get(addr, 0) < ENCOUNTER_RETRY_S:
                return False
            self.attempts[addr] = now
            if len(self.attempts) > 1024:
                self.attempts = {k: t for k, t in self.attempts.items() if now - t < ENCOUNTER_RETRY_S}
            return True

    def finished(self, enc: str):
        now = time.time()
        with self.lock:
            self.done[enc] = now
            if len(self.done) > 4096:
                self.done = {k: t for k, t in self.done.items() if now - t < 2 * ENCOUNTER_ROTATE_S + 60}

    def heal_allowed(self, addr: tuple) -> bool:
        now = time.time()
        with self.lock:
            if now - self.heal_last.get(addr, -1e18) < ENCOUNTER_CATCHUP_GAP_S:
                self.heal["rate_limited"] += 1
                TELEMETRY.inc("encounter_catchup_rate_limited")
                return False
            self.heal_last[addr] = now
            return True


def _encounter_paths() -> tuple:
    override = os.environ.get(ENCOUNTER_STORE_ENV, "").strip()
    store = Path(override) if override else Path.home() / ".omni" / "encounters.json"
    return store, store.with_name("encounter_card_ed25519.key")


ENCOUNTERS = EncounterStore(*_encounter_paths())


def encounter_beacon_id():
    """The rotating id for the open beacon, or None while encounters are off (nothing new is sent)."""
    return ENCOUNTERS.beacon_id() if ENCOUNTERS.enabled else None


def encounter_heal(host: str, port: int) -> dict:
    """Swarm healing after an encounter: the existing negentropy catch-up with that one peer,
    at most once per peer per ENCOUNTER_CATCHUP_GAP_S. Runs under the global catch-up lock."""
    if not ENCOUNTERS.heal_allowed((host, int(port))):
        return {"status": "RATE_LIMITED"}
    if not STATE.catchup_lock.acquire(timeout=60):
        return {"status": "SKIPPED"}
    try:
        stats = reconcile_with_peer(host, int(port))
    finally:
        STATE.catchup_lock.release()
    with ENCOUNTERS.lock:
        h = ENCOUNTERS.heal
        h["runs"] += 1
        h["last_at"] = int(time.time())
        h["last_stored"], h["last_pushed"] = stats.get("stored", 0), stats.get("pushed", 0)
        h["last_ok"] = stats.get("error") is None
    TELEMETRY.inc("encounter_catchup_runs")
    if stats.get("stored") or stats.get("pushed"):
        print(f"[✓] Encounter catch-up: stored={stats.get('stored')} pushed={stats.get('pushed')}", flush=True)
    return dict(stats, status="OK")


def encounter_handshake(host: str, port: int, peer_enc: str) -> dict:
    """Client side. Round 1: hellos (no names). Round 2 only if a card is missing on either side."""
    hello = ENCOUNTERS.my_hello(peer_enc)
    code, resp, _ = _peer_post(host, port, "/p2p/encounter", {"schema": ENCOUNTER_SCHEMA, "hello": hello},
                               timeout=8.0)
    if code != 200 or not isinstance(resp.get("hello"), dict):
        raise RuntimeError(f"/p2p/encounter answered {code}")
    sh = resp["hello"]
    spk, sts, ssig = str(sh.get("card_pubkey", "")), sh.get("ts"), str(sh.get("sig", ""))
    if not _PUBKEY_RE.fullmatch(spk) or isinstance(sts, bool) or not isinstance(sts, int) \
            or abs(now_ms() - sts) > ENCOUNTER_HELLO_WINDOW_MS \
            or not _ed25519_ok(spk, ssig, encounter_hello_bytes(spk, STATE.mesh_id, sts, hello["card_pubkey"])):
        raise RuntimeError("bad encounter hello from peer")
    if spk == hello["card_pubkey"]:
        raise RuntimeError("that is us")
    they_need = resp.get("need_card") is True
    we_need = not ENCOUNTERS.knows(spk)
    their_card = None
    if they_need or we_need:
        body = {"schema": ENCOUNTER_SCHEMA, "hello": ENCOUNTERS.my_hello(peer_enc), "want_card": we_need}
        if they_need:
            body["card"] = ENCOUNTERS.my_card()
        code, resp2, _ = _peer_post(host, port, "/p2p/encounter", body, timeout=8.0)
        if code != 200:
            raise RuntimeError(f"/p2p/encounter (cards) answered {code}")
        if we_need:
            their_card = verify_encounter_card(resp2.get("card"))
            if their_card["card_pubkey"] != spk:
                raise RuntimeError("card key doesn't match the hello")
    rec = ENCOUNTERS.met(spk, their_card)
    return {"first": we_need, "record": rec["id"] if rec else None}


def _encounter_run(host: str, port: int, enc: str):
    try:
        out = encounter_handshake(host, port, enc)
        ENCOUNTERS.finished(enc)
        with ENCOUNTERS.lock:
            ENCOUNTERS.handshakes["ok"] += 1
        TELEMETRY.inc("encounter_handshakes_ok")
        if out["first"]:
            print(f"[✓] Encounter: met someone new (record {out['record']})", flush=True)
    except Exception:
        with ENCOUNTERS.lock:
            ENCOUNTERS.handshakes["failed"] += 1
        TELEMETRY.inc("encounter_handshakes_failed")
        return
    try:
        encounter_heal(host, port)
    except Exception as e:
        print(f"[!] Encounter catch-up failed: {type(e).__name__}", flush=True)


def encounter_on_beacon(msg: dict, peer_ip: str, peer_port: int, is_new: bool):
    """Called for every accepted same-mesh open beacon. Starts a handshake (in a thread) when we are
    opted in, the peer advertises an encounter id (= it is opted in too), and it's a new id or the peer
    is back after a gap."""
    if not ENCOUNTERS.enabled:
        return
    enc = msg.get("enc")
    if not isinstance(enc, str) or not _ENC_ID_RE.fullmatch(enc) or ENCOUNTERS.is_my_beacon_id(enc):
        return
    if not ENCOUNTERS.try_start((peer_ip, int(peer_port)), enc, force=is_new):
        return
    threading.Thread(target=_encounter_run, args=(peer_ip, int(peer_port), enc), daemon=True).start()


def answer_encounter(data, ip: str) -> tuple:
    """Server side of POST /p2p/encounter (mesh header + known peer already checked)."""
    if not ENCOUNTERS.enabled:
        return {"status": "ERROR", "message": "encounters are off on this node"}, 404
    if not isinstance(data, dict) or data.get("schema") != ENCOUNTER_SCHEMA \
            or set(data) - {"schema", "hello", "card", "want_card"}:
        return {"status": "ERROR", "message": "bad encounter request"}, 400
    h = data.get("hello")
    if not isinstance(h, dict) or set(h) != ENCOUNTER_HELLO_FIELDS:
        return {"status": "ERROR", "message": "'hello' must be {card_pubkey, ts, sig}"}, 400
    cpk, ts, sig = h["card_pubkey"], h["ts"], h["sig"]
    if not isinstance(cpk, str) or not _PUBKEY_RE.fullmatch(cpk) or isinstance(ts, bool) or not isinstance(ts, int) \
            or abs(now_ms() - ts) > ENCOUNTER_HELLO_WINDOW_MS or not isinstance(sig, str):
        return {"status": "ERROR", "message": "bad hello"}, 400
    with ENCOUNTERS.lock:
        binds = [b for b in (ENCOUNTERS.enc_id, ENCOUNTERS.enc_prev) if b]
    if not any(_ed25519_ok(cpk, sig, encounter_hello_bytes(cpk, STATE.mesh_id, ts, b)) for b in binds):
        TELEMETRY.inc("encounter_hello_rejected")
        return {"status": "ERROR", "message": "bad hello signature"}, 401
    if cpk == ENCOUNTERS.pubkey():
        return {"status": "ERROR", "message": "that is us"}, 400
    resp = {"status": "OK", "schema": ENCOUNTER_SCHEMA, "hello": ENCOUNTERS.my_hello(cpk)}
    if "card" in data:
        try:
            card = verify_encounter_card(data["card"])
        except ValueError as e:
            return {"status": "ERROR", "message": str(e)}, 400
        if card["card_pubkey"] != cpk:
            return {"status": "ERROR", "message": "card key doesn't match the hello"}, 400
        ENCOUNTERS.met(cpk, card)
    elif ENCOUNTERS.knows(cpk):
        ENCOUNTERS.met(cpk)
    resp["need_card"] = not ENCOUNTERS.knows(cpk)
    if data.get("want_card") is True:
        resp["card"] = ENCOUNTERS.my_card()     # only to a peer that proved its key and asked
    return resp, 200


def introduced_list() -> list:
    """v8.36.3: people met in person over a completed Bluetooth introduction (BLE_MET: signature-verified,
    and since v8.36.0 only after a mutual pairing proof). A QR/code pairing alone is not a meeting and is
    not listed. Name: the one they introduced themselves with, else the pairing's name."""
    names = {e["pubkey"]: e.get("name") or "" for e in STATE.paired.entries()}
    out = []
    for r in BLE_MET.view():
        out.append({"id": r["id"], "display_name": r["name"] or names.get(r["node_id"], ""),
                    "via": "bluetooth", "paired": r["node_id"] in names,
                    "first_met": int(float(r["first_met"] or 0) * 1000),
                    "last_met": int(float(r["last_met"] or 0) * 1000)})
    return out


def encounters_list() -> dict:
    with ENCOUNTERS.lock:
        heal = dict(ENCOUNTERS.heal)
        hs = dict(ENCOUNTERS.handshakes)
    items = ENCOUNTERS.view()
    intro = introduced_list()
    return {"status": "OK", "enabled": ENCOUNTERS.enabled, "display_name": ENCOUNTERS.display_name,
            "count": len(items), "encounters": items, "handshakes": hs, "healing": heal,
            "ble": BLE_ENC.view(),      # v8.35.0: Bluetooth sightings (counts only)
            # v8.36.3: the "People you met" surface also lists paired people met over Bluetooth, and says
            # honestly why the stranger list can stay empty (no open beacons while quiet mode is active).
            "introduced": intro, "introduced_count": len(intro),
            "paired": len(STATE.paired), "quiet": quiet_active()}


# === BLE encounters (v8.35.0) ====================================================================
# Two phones meeting with no shared Wi-Fi. The phone shell (Omni Node) owns the Bluetooth radio:
#   * GET  :5000/api/encounters/ble             -> the current rotating `enc` id framed for the 0xFFA3
#     advertisement (omni_ble_discovery_engine.encode_enc_service_data). enabled=false and no id while
#     encounters are off, so the phone stops advertising.
#   * POST :5000/api/encounters/ble/sightings   {"seen": ["<32 hex enc>", ...]} -> the enc ids the phone
#     heard. Kept in memory only (enc -> last seen, bounded, 2 rotations + 60 s), never on disk, no device
#     address. A sighting carries no IP, so the daemon finishes the meeting over whatever transport already
#     reaches a peer: it runs the EXISTING encounter handshake (POST :5005/p2p/encounter, client hello bound
#     to the sighted enc) against the reachable candidates (fresh radio peers such as Wi-Fi Aware, nodes met
#     over BLE introductions, fresh LAN peers), at most BLE_ENC_PROBE_MAX per pass. Only the peer whose
#     current/previous enc matches accepts the hello (others answer 401), so a sighting can't be completed
#     by the wrong node. No new :5005 wire format.
# Both endpoints are loopback-only (never in REMOTE_*_PATHS), plus the local token when on.
BLE_ENC_TTL_S = 2 * ENCOUNTER_ROTATE_S + 60
BLE_ENC_MAX = 256
BLE_ENC_REPORT_MAX = 32
BLE_ENC_PROBE_MAX = max(1, int(_env_float("OMNI_BLE_ENC_PROBE_MAX", 6)))
BLE_ENC_PROBE_GAP_S = ENCOUNTER_RETRY_S     # per (enc, address)


class BleEncounterSightings:
    """In-memory: rotating enc ids heard over BLE, and which (enc, address) pairs were already tried."""

    def __init__(self):
        self.lock = threading.Lock()
        self.seen = {}          # enc -> last seen (time.time())
        self.probed = {}        # (enc, host, port) -> last probe (memory only)
        self.busy = False
        self.stats = {"reports": 0, "kept": 0, "ignored": 0, "probes": 0, "resolved": 0, "last_resolved_at": None}

    def _prune(self, now: float):
        self.seen = {k: t for k, t in self.seen.items() if now - t < BLE_ENC_TTL_S}
        self.probed = {k: t for k, t in self.probed.items() if now - t < max(BLE_ENC_PROBE_GAP_S, BLE_ENC_TTL_S)}

    def note(self, encs: list, now: float = None) -> tuple:
        """(kept, ignored). Own ids and malformed values are ignored."""
        now = time.time() if now is None else now
        kept = ignored = 0
        with self.lock:
            self._prune(now)
            self.stats["reports"] += 1
            for enc in encs:
                e = enc.strip().lower() if isinstance(enc, str) else None
                if not e or not _ENC_ID_RE.fullmatch(e) or ENCOUNTERS.is_my_beacon_id(e):
                    ignored += 1
                    continue
                self.seen[e] = now
                kept += 1
            if len(self.seen) > BLE_ENC_MAX:
                for k in sorted(self.seen, key=self.seen.get)[: len(self.seen) - BLE_ENC_MAX]:
                    del self.seen[k]
            self.stats["kept"] += kept
            self.stats["ignored"] += ignored
        return kept, ignored

    def pending(self, now: float = None) -> list:
        """Fresh sighted ids no handshake has finished with yet, freshest first."""
        now = time.time() if now is None else now
        with ENCOUNTERS.lock:
            done = dict(ENCOUNTERS.done)
        with self.lock:
            self._prune(now)
            items = sorted(self.seen.items(), key=lambda kv: -kv[1])
        gap = 2 * ENCOUNTER_ROTATE_S + 60
        return [e for e, _ in items if not (e in done and now - done[e] < gap)]

    def claim(self, enc: str, host: str, port: int) -> bool:
        now = time.time()
        with self.lock:
            k = (enc, host, int(port))
            if now - self.probed.get(k, -1e18) < BLE_ENC_PROBE_GAP_S:
                return False
            self.probed[k] = now
            self.stats["probes"] += 1
            return True

    def clear(self):
        with self.lock:
            self.seen.clear()
            self.probed.clear()

    def view(self) -> dict:
        now = time.time()
        with self.lock:
            self._prune(now)
            return dict(self.stats, sightings=len(self.seen))


BLE_ENC = BleEncounterSightings()


def ble_encounter_candidates() -> list:
    """(host, port) pairs a sighted peer might be reachable at, without any BLE address: fresh radio
    peers (Wi-Fi Aware data paths, phone-reported), nodes met over a BLE introduction (their endpoints,
    inside the dial window), then fresh LAN peers. Deduplicated, in that order."""
    out = []
    for host, port, _ in radio_peers_fresh():
        out.append((host, int(port)))
    for host, port, _ in BLE_MET.dial_targets():
        out.append((host, int(port)))
    now = time.time()
    with STATE.lock:
        out += [(p["ip"], int(p.get("port", P2P_SYNC_PORT))) for p in STATE.active_peers.values()
                if now - p["last_seen"] < 15.0]
    seen, uniq = set(), []
    for c in out:
        if c not in seen and not ((c[0] == LOCAL_IP or _is_loopback(c[0])) and c[1] == P2P_SYNC_PORT):
            seen.add(c)
            uniq.append(c)
    return uniq


def _ble_encounter_resolve():
    """One pass (in a thread, one at a time): for each pending sighted enc, try the encounter handshake
    against up to BLE_ENC_PROBE_MAX candidates. A match finishes the meeting exactly like a LAN beacon
    would (record, then the rate-limited catch-up)."""
    try:
        for enc in BLE_ENC.pending():
            if not ENCOUNTERS.enabled:
                return
            tried = 0
            for host, port in ble_encounter_candidates():
                if tried >= BLE_ENC_PROBE_MAX:
                    break
                if not BLE_ENC.claim(enc, host, port):
                    continue
                tried += 1
                try:
                    out = encounter_handshake(host, port, enc)
                except Exception:
                    continue           # not that peer (401), unreachable, or encounters off there
                ENCOUNTERS.finished(enc)
                with ENCOUNTERS.lock:
                    ENCOUNTERS.handshakes["ok"] += 1
                with BLE_ENC.lock:
                    BLE_ENC.stats["resolved"] += 1
                    BLE_ENC.stats["last_resolved_at"] = int(time.time())
                TELEMETRY.inc("encounter_handshakes_ok")
                TELEMETRY.inc("ble_encounters_resolved")
                if out.get("first"):
                    print(f"[✓] Encounter (Bluetooth sighting): met someone new (record {out['record']})", flush=True)
                try:
                    encounter_heal(host, port)
                except Exception as e:
                    print(f"[!] Encounter catch-up failed: {type(e).__name__}", flush=True)
                break
    finally:
        with BLE_ENC.lock:
            BLE_ENC.busy = False


def _ble_encounter_kick() -> bool:
    with BLE_ENC.lock:
        if BLE_ENC.busy:
            return False
        BLE_ENC.busy = True
    threading.Thread(target=_ble_encounter_resolve, name="ble-encounters", daemon=True).start()
    return True


def ble_encounter_advert() -> dict:
    """GET /api/encounters/ble: what the phone should advertise right now."""
    base = {"status": "OK", "service_uuid": ble_engine.ENC_SERVICE_UUID_STR, "rotate_s": int(ENCOUNTER_ROTATE_S)}
    if not ENCOUNTERS.enabled:
        return dict(base, enabled=False, enc=None, service_data_hex="", expires_in_s=0)
    enc = ENCOUNTERS.beacon_id()
    with ENCOUNTERS.lock:
        left = max(0.0, ENCOUNTERS.enc_at + ENCOUNTER_ROTATE_S - time.time())
    return dict(base, enabled=True, enc=enc, service_data_hex=ble_engine.encode_enc_service_data(enc).hex(),
                expires_in_s=round(left, 1))


def ble_encounter_sightings(data) -> tuple:
    """POST /api/encounters/ble/sightings {"seen": [enc, ...]}."""
    if not ENCOUNTERS.enabled:
        BLE_ENC.clear()
        return {"status": "ERROR", "message": "encounters are off on this node"}, 409
    if not isinstance(data, dict) or set(data) != {"seen"} or not isinstance(data["seen"], list) \
            or len(data["seen"]) > BLE_ENC_REPORT_MAX:
        return {"status": "ERROR",
                "message": f"body must be {{\"seen\": [up to {BLE_ENC_REPORT_MAX} encounter ids]}}"}, 400
    kept, ignored = BLE_ENC.note(data["seen"])
    TELEMETRY.inc("ble_encounter_sightings", kept)
    pending = BLE_ENC.pending()
    started = _ble_encounter_kick() if pending else False
    return {"status": "OK", "kept": kept, "ignored": ignored, "pending": len(pending),
            "candidates": len(ble_encounter_candidates()), "resolving": started or BLE_ENC.busy}, 200


NODE_FEATURES.append("encounters")
NODE_FEATURES.append("ble_discovery")
NODE_FEATURES.append("ble_encounters")
NODE_FEATURES.append("ble_rpa")          # v8.35.0: 0xFFA0 carries a resolvable rotating token, never key bytes
NODE_FEATURES.append("ble_intro_v3")     # v8.36.0: GATT introduction only after mutual pairing proof (encrypted)
NODE_FEATURES.append("encounters_introduced")   # v8.36.3: GET /api/encounters lists people met over Bluetooth
NODE_FEATURES.append("aware_rpa")        # v8.36.0: Wi-Fi Aware publish carries a resolvable token, never the key
NODE_FEATURES.append("aware_psk")        # v8.36.1: per-pairing, per-session Wi-Fi Aware passphrase (no shared one)
# === end encounters ==============================================================================


class ContinuityIPCHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def do_OPTIONS(self):
        # Private Network Access: a hosted https page fetching this loopback daemon only gets
        # past Chrome's preflight if the answer carries Allow-Private-Network, and only headers
        # listed here may be sent — the local token included.
        self.send_response(200)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Omni-Local-Token")
        self.send_header("Access-Control-Allow-Private-Network", "true")
        self.end_headers()

    def _send_json(self, status_code: int, obj: dict):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", self.headers.get("Origin") if self.headers.get("Origin") in ("http://127.0.0.1", "https://muse.ai") else "http://127.0.0.1")
        # Private Network Access: a simple (non-preflighted) read of this loopback daemon is
        # only usable by a hosted https page when the answer carries this header too.
        self.send_header("Access-Control-Allow-Private-Network", "true")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle_bug_report(self):
        data, ok = self._read_small_json(BUG_REPORT_MAX_BYTES)
        if not ok:
            return
        via = "loopback" if _is_loopback(self.client_address[0]) else "remote_hub"
        try:
            resp, status = store_bug_report(data, via=via)
        except Exception as e:
            resp, status = {"status": "ERROR", "message": f"could not store bug report: {e}"}, 500
        self._send_json(status, resp)

    def _read_small_json(self, max_bytes: int):
        """(data, ok). Content-Length or chunked body (v8.12.1). Sends the error itself when not ok:
        411 when there is no body at all (same answer as before for a missing Content-Length),
        413 too large, 400 malformed."""
        try:
            raw = read_request_body(self, max_bytes)
        except BodyError as e:
            if e.status == 413:
                self.close_connection = True   # rest of the oversized body is never read
            self._send_json(e.status, {"status": "ERROR", "message": e.message})
            return None, False
        if not raw.strip():
            self._send_json(411, {"status": "ERROR", "message": "request body required (Content-Length or chunked)"})
            return None, False
        try:
            return json.loads(raw.decode("utf-8")), True
        except (ValueError, UnicodeDecodeError):
            self._send_json(400, {"status": "ERROR", "message": "body must be valid UTF-8 JSON"})
            return None, False

    def _credits_call(self, fn, *args):
        """Runs a credits function and maps ledger tamper/corruption to 409. Non-loopback callers only get
        here on /api/credits/send, /balance and /history (remote hub + bearer token, v8.15.0);
        /api/credits/transfer and /grant are not in REMOTE_*_PATHS, so remote_gate refused them."""
        try:
            resp, status = fn(*args)
        except LedgerIntegrityError as e:
            resp, status = {"status": "ERROR", "message": str(e), "integrity": "FAILED",
                            "event_id": e.event_id}, 409
        except Exception as e:
            resp, status = {"status": "ERROR", "message": f"credits ledger error: {e}"}, 500
        self._send_json(status, resp)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        # Loopback: open as before. Non-loopback: remote hub on + bearer token, else 403/401.
        if not remote_gate(self, "GET", path):
            return
        if path.startswith("/api/assets/"):
            serve_asset(self, path.rsplit("/", 1)[-1])
            return
        if path.startswith("/api/updates/"):
            handle_updates_api(self, path, query)      # v8.30.0, loopback only (+ local token)
            return
        if path in ("/api/pair/list", "/api/pair/offer"):
            # v8.24.0, loopback only (plus the local token when the node runs with OMNI_LOCAL_TOKEN=1).
            if not _is_loopback(self.client_address[0]):
                _deny(self, 403, "loopback only")
                return
            self._send_json(200, pair_list() if path == "/api/pair/list" else pair_offer_view())
            return
        if path == "/api/encounters/ble":
            # v8.35.0, loopback only (never in REMOTE_GET_PATHS), plus the local token when on.
            if not _is_loopback(self.client_address[0]):
                _deny(self, 403, "loopback only")
                return
            if query:
                self._send_json(400, {"status": "ERROR", "message": "no parameters accepted"})
                return
            self._send_json(200, ble_encounter_advert())
            return
        if path == "/api/encounters":
            # v8.29.0, loopback only (never in REMOTE_GET_PATHS), plus the local token when on.
            if not _is_loopback(self.client_address[0]):
                _deny(self, 403, "loopback only")
                return
            if query:
                self._send_json(400, {"status": "ERROR", "message": "no parameters accepted"})
                return
            self._send_json(200, encounters_list())
            return
        if path == "/api/sync/peers":
            peers = [{"host": h, "port": p, "transport": v["transport"], "node_hash": v["node_hash"],
                      "age_s": round(time.time() - v["last_seen"], 1)} for h, p, v in radio_peers_fresh()]
            static = [{"host": h, "port": p, "transport": "static"} for h, p in STATE.sync_peers]
            with STATE.lock:
                lan = [{"host": v["ip"], "port": int(v.get("port") or P2P_SYNC_PORT), "transport": "udp_beacon",
                        "age_s": round(time.time() - v["last_seen"], 1)} for v in STATE.active_peers.values()]
            self._send_json(200, {"status": "OK", "radio": peers, "static": static, "lan": lan})
            return
        if path == "/api/credits/balance":
            params = urllib.parse.parse_qs(query or "", keep_blank_values=True)
            self._credits_call(credits_balance, (params.get("pubkey") or [""])[-1],
                               _is_loopback(self.client_address[0]))
            return
        if path == "/api/credits/history":
            self._credits_call(credits_history, query)
            return
        if path == "/api/signal/poll":
            resp, status = signal_poll(query)
            self._send_json(status, resp)
            return
        if path == "/api/signal/ice-config":
            try:
                reached = self.connection.getsockname()[0]
            except Exception:
                reached = ""
            resp, status = signal_ice_config(query, reached)
            self._send_json(status, resp)
            return
        if path == "/api/relay/status" and _is_loopback(self.client_address[0]):
            self._send_json(200, dict(relay_status(), status="OK"))
            return
        if path in USER_GET_ROUTES:
            try:
                resp, status = USER_GET_ROUTES[path](self, query)
            except Exception as e:
                resp, status = {"status": "ERROR", "message": f"{path} failed: {type(e).__name__}: {e}"}, 500
            self._send_json(status, resp)
            return
        if path == "/api/telemetry/summary":
            if query:
                self._send_json(400, {"status": "ERROR", "message": "no parameters accepted"})
                return
            try:
                self._send_json(200, build_telemetry_summary())
            except Exception as e:
                self._send_json(500, {"status": "ERROR", "message": f"telemetry summary failed: {type(e).__name__}"})
            return
        if path == "/api/events/feed":
            try:
                q = parse_feed_query(query)
            except ValueError as e:
                self._send_json(400, {"status": "ERROR", "message": str(e)})
                return
            try:
                resp = list_feed_events(q["limit"], q["before"], q["since"], q["type"])
            except Exception as e:
                self._send_json(500, {"status": "ERROR", "message": f"feed read failed: {e}"})
                return
            self._send_json(200, resp)
            return
        if path == "/api/bugs/list":
            # Loopback only: not in REMOTE_GET_PATHS, so remote_gate already refused other callers.
            try:
                limit = parse_bug_list_query(query)
            except ValueError as e:
                self._send_json(400, {"status": "ERROR", "message": str(e)})
                return
            try:
                self._send_json(200, list_bug_reports(limit))
            except Exception as e:
                self._send_json(500, {"status": "ERROR", "message": f"bug list read failed: {e}"})
            return
        if path in ("/api/events/stats", "/api/events/list"):
            db_path = Path.cwd() / "continuity_events.db"
            count = 0
            last_hash = "0x" + "0" * 64
            if db_path.exists():
                try:
                    conn = sqlite3.connect(str(db_path))
                    c = conn.cursor()
                    c.execute("SELECT COUNT(*) FROM events;")
                    count = c.fetchone()[0]
                    c.execute("SELECT event_id FROM events ORDER BY id DESC LIMIT 1;")
                    row = c.fetchone()
                    if row and row[0]:
                        last_hash = row[0]
                    conn.close()
                except Exception:
                    pass

            resp_data = {
                "status": "OK",
                "db_mode": "WAL",
                "total_events": count,
                "last_merkle_hash": last_hash,
                "node_id": STATE.node_id
            }
            body = json.dumps(resp_data).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except Exception:
                pass
        else:
            self.send_error(404, "Endpoint Not Found")

    def do_POST(self):
        if not remote_gate(self, "POST", self.path):
            return
        if self.path.startswith("/api/assets/"):
            store_asset(self, self.path.rsplit("/", 1)[-1])
            return
        if self.path == "/api/sync/peers":
            # Loopback-only (never in REMOTE_POST_PATHS): an app on this device hands in a peer it
            # found over BLE / Wi-Fi Aware / LAN scan. Re-post within RADIO_PEER_TTL to keep it.
            data, ok = self._read_small_json(4096)
            if ok:
                resp, status = add_radio_peer(data)
                self._send_json(status, resp)
            return
        if self.path in ("/api/pair/offer", "/api/pair/cancel", "/api/pair/accept", "/api/pair/remove"):
            # v8.24.0 pairing. Loopback only (never in REMOTE_POST_PATHS), plus the local token when on.
            if not _is_loopback(self.client_address[0]):
                _deny(self, 403, "loopback only")
                return
            try:
                raw = read_request_body(self, 16 * 1024)
                data = json.loads(raw.decode("utf-8")) if raw.strip() else {}
            except BodyError as e:
                self._send_json(e.status, {"status": "ERROR", "message": e.message})
                return
            except (ValueError, UnicodeDecodeError):
                self._send_json(400, {"status": "ERROR", "message": "body must be valid UTF-8 JSON"})
                return
            if self.path == "/api/pair/offer":
                resp, status = pair_offer_create(data)
            elif self.path == "/api/pair/cancel":
                resp, status = pair_offer_cancel()
            elif self.path == "/api/pair/accept":
                resp, status = pair_accept(data)
            else:
                resp, status = pair_remove(data)
            self._send_json(status, resp)
            return
        if self.path == "/api/encounters/ble/sightings":
            # v8.35.0, loopback only (never in REMOTE_POST_PATHS).
            if not _is_loopback(self.client_address[0]):
                _deny(self, 403, "loopback only")
                return
            data, ok = self._read_small_json(4096)
            if ok:
                resp, status = ble_encounter_sightings(data)
                self._send_json(status, resp)
            return
        if self.path == "/api/encounters/settings":
            # v8.29.0, loopback only (never in REMOTE_POST_PATHS).
            if not _is_loopback(self.client_address[0]):
                _deny(self, 403, "loopback only")
                return
            data, ok = self._read_small_json(1024)
            if ok:
                resp, status = ENCOUNTERS.settings(data)
                self._send_json(status, resp)
            return
        if self.path == "/api/relay/config":
            # Loopback-only (never in REMOTE_POST_PATHS): Omni Node turns the phone relay on/off and caps it.
            if not _is_loopback(self.client_address[0]):
                _deny(self, 403, "loopback only")
                return
            data, ok = self._read_small_json(4096)
            if ok:
                resp, status = relay_config(data)
                self._send_json(status, resp)
            return
        if self.path == "/api/sync/catchup":
            # Loopback-only (never in REMOTE_POST_PATHS): run a catch-up pass now and report it.
            try:
                n = min(int(self.headers.get("Content-Length", 0) or 0), 65536)
                if n > 0:
                    self.rfile.read(n)
            except ValueError:
                pass
            self._send_json(200, run_catchup(wait=True))
            return
        if self.path == "/api/bugs/report":
            self._handle_bug_report()
            return
        if self.path == "/api/signal/send":
            data, ok = self._read_small_json(SIGNAL_MAX_BODY_BYTES)
            if ok:
                resp, status = signal_send(data)
                self._send_json(status, resp)
            return
        if self.path in USER_POST_ROUTES:
            max_bytes, fn = USER_POST_ROUTES[self.path]
            data, ok = self._read_small_json(max_bytes)
            if ok:
                try:
                    resp, status = fn(self, data)
                except Exception as e:
                    resp, status = {"status": "ERROR", "message": f"{self.path} failed: {type(e).__name__}: {e}"}, 500
                self._send_json(status, resp)
            return
        if self.path == "/api/credits/send":
            data, ok = self._read_small_json(CREDIT_BODY_MAX_BYTES)
            if ok:
                self._credits_call(credits_send, data)
            return
        if self.path in ("/api/credits/transfer", "/api/credits/grant"):
            data, ok = self._read_small_json(CREDIT_BODY_MAX_BYTES)
            if ok:
                self._credits_call(credits_transfer if self.path.endswith("transfer") else credits_grant, data)
            return
        if self.path == "/api/events/append":
            # v8.12.1: Content-Length or chunked; an empty body is refused instead of being stored
            # as an empty USER_ACTION event (the KickBack "posts never show up" bug).
            try:
                data = read_json_body(self, MAX_PAYLOAD_SIZE)
            except BodyError as e:
                if e.status == 413:
                    self.close_connection = True
                TELEMETRY.inc("append_rejected_body")
                self._send_json(e.status, {"status": "ERROR", "message": e.message})
                return
            if not isinstance(data, dict) or not data:
                TELEMETRY.inc("append_rejected_body")
                self._send_json(400, {"status": "ERROR", "message": "body must be a non-empty JSON object"})
                return
            try:
                if str(data.get("action", "")).strip() == CREDIT_ACTION:
                    # Ledger entries only come from /api/credits/*, where overdraft checks run.
                    resp_data, status_code = {"status": "ERROR", "message":
                                              "credit_entry events can only be written via /api/credits/*"}, 403
                elif str(data.get("action", "")).strip() in RESERVED_USER_ACTIONS:
                    # Schema-checked, person-signed types have their own endpoint (v8.13.0+).
                    act = str(data.get("action", "")).strip()
                    resp_data, status_code = {"status": "ERROR", "message":
                                              f"{act} events can only be written via {RESERVED_USER_ACTIONS[act]}"}, 403
                elif _is_loopback(self.client_address[0]):
                    resp_data, status_code = process_and_store_event(data, origin_peer=None)
                else:
                    # Remote app (token already checked): store the event the PHONE signed, verified
                    # exactly like a peer event. The node key never signs for a remote app.
                    try:
                        event = unwrap_remote_event(data)
                    except ValueError as e:
                        resp_data, status_code = {"status": "ERROR", "message": str(e)}, 400
                    else:
                        resp_data, status_code = process_and_store_event(event, origin_peer=self.client_address[0])
                body = json.dumps(resp_data).encode("utf-8")
                self.send_response(status_code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                try:
                    self.wfile.write(body)
                except Exception:
                    pass
            except Exception as e:
                self.send_error(400, f"Bad Request: {e}")
        else:
            self.send_error(404, "Endpoint Not Found")

    def do_DELETE(self):
        """v8.29.0: DELETE /api/encounters (forget all) and /api/encounters/<id>. Loopback only; not
        listed in the CORS preflight answer, so a web page can't send it."""
        path, _, query = self.path.partition("?")
        if not remote_gate(self, "DELETE", path):
            return
        if not _is_loopback(self.client_address[0]):
            _deny(self, 403, "loopback only")
            return
        if path == "/api/encounters":
            self._send_json(200, {"status": "OK", "forgotten": ENCOUNTERS.forget() + BLE_MET.forget()})
            return
        if path.startswith("/api/encounters/"):
            rid = path[len("/api/encounters/"):]
            if not _ENC_RECORD_ID_RE.fullmatch(rid):
                self._send_json(400, {"status": "ERROR", "message": "id must be 16 hex characters"})
                return
            n = ENCOUNTERS.forget(rid) or BLE_MET.forget(rid)     # v8.36.3: met-over-Bluetooth records too
            self._send_json(200 if n else 404, {"status": "OK", "forgotten": n} if n else
                            {"status": "ERROR", "message": "no such encounter"})
            return
        self.send_error(404, "Endpoint Not Found")

class P2PSyncHandler(BaseHTTPRequestHandler):
    _session = None     # set once a request proves a signed session (quiet mode, v8.24.0)

    def log_message(self, format, *args):
        return

    # ---- v8.24.0 quiet mode: unknown callers get the connection closed without a single byte
    def _quiet(self) -> bool:
        return quiet_active() and self._session is None

    def _silent(self, fail: bool = True):
        """Close without answering: no status line, no Server banner, no body."""
        self.close_connection = True
        if fail:
            STATE.p2p_gate.fail(_bare(self.client_address[0]))
        TELEMETRY.inc("p2p_quiet_dropped")

    def send_error(self, code, message=None, explain=None):
        if self._quiet():
            self._silent()
            return
        super().send_error(code, message, explain)

    def _mesh_ok(self, their_mesh) -> bool:
        if self._session is not None:
            return True     # a signed session replaces the mesh header
        return their_mesh is not None and their_mesh.strip() == STATE.mesh_id

    def _known_peer(self, ip: str) -> bool:
        return self._session is not None or catchup_peer_allowed(ip)

    def _read_capped(self, max_bytes: int):
        try:
            n = int(self.headers.get("Content-Length", "") or -1)
        except ValueError:
            return None
        if n < 0 or n > max_bytes or (self.headers.get("Transfer-Encoding") or "").strip():
            return None
        data = self.rfile.read(n) if n else b""
        return data if len(data) == n else None

    def _handle_pair(self):
        raw = self._read_capped(PAIR_BODY_MAX)
        try:
            data = json.loads(raw.decode("utf-8")) if raw else None
        except (ValueError, UnicodeDecodeError):
            data = None
        resp, code = answer_pair(data, _bare(self.client_address[0]))
        self._json_reply(code, resp)

    def _handle_auth(self):
        ip = _bare(self.client_address[0])
        raw = self._read_capped(PAIR_BODY_MAX)
        try:
            data = json.loads(raw.decode("utf-8")) if raw else None
        except (ValueError, UnicodeDecodeError):
            data = None
        resp = answer_auth(data, ip)
        if resp is None:
            TELEMETRY.inc("p2p_auth_failed")
            self._silent()
            return
        STATE.p2p_gate.ok(ip)
        self._json_reply(200, resp)

    def handle_one_request(self):
        self._session = None
        super().handle_one_request()

    def do_GET(self):
        """v8.30.0: GET /p2p/updates/* only, inside a signed session (paired devices). Strangers get the
        quiet-mode silence; anything else is 404 (silent in quiet mode, like before)."""
        self._session = None
        path = self.path.partition("?")[0]
        is_asset = bool(re.fullmatch(r"/p2p/assets/[0-9a-f]{64}", path))
        if is_asset:
            if quiet_active():
                sess = verify_session(self.headers.get(qm.SESSION_HEADER), _bare(self.client_address[0]),
                                      "GET", self.path, b"")
                if sess is None:
                    self._silent()
                    return
                self._session = sess
                TELEMETRY.inc("p2p_session_requests")
            else:
                if not self._mesh_ok(self.headers.get(MESH_HEADER)):
                    self.reject_mesh(self.headers.get(MESH_HEADER))
                    return
                if not self._known_peer(self.client_address[0]):
                    _deny(self, 403, "asset reads are only served to known peers on this mesh")
                    return
            self._serve_peer_asset(path.rsplit("/", 1)[-1])
            return
        if not path.startswith("/p2p/updates/"):
            self.send_error(404, "Endpoint Not Found")
            return
        if not quiet_active():
            _deny(self, 403, "update sharing is only for paired devices")
            return
        sess = verify_session(self.headers.get(qm.SESSION_HEADER), _bare(self.client_address[0]),
                              "GET", self.path, b"")
        if sess is None:
            self._silent()
            return
        self._session = sess
        TELEMETRY.inc("p2p_session_requests")
        answer_p2p_update_get(self, path)

    def _serve_peer_asset(self, sha: str):
        try:
            path = _asset_path(sha)
        except ValueError as e:
            self._json_reply(400, {"status": "ERROR", "message": str(e)})
            return
        if not path.exists():
            self._json_reply(404, {"status": "ERROR", "message": "asset not found"})
            return
        body = path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("X-Omni-Asset-Sha256", sha)
        self.send_header("Cache-Control", "public, max-age=31536000, immutable")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self._session = None
        if self.path == "/p2p/pair" and pair_offer_active():
            self._handle_pair()      # reachable only while an offer shows
            return
        if quiet_active():
            if self.path == "/p2p/auth":
                self._handle_auth()
                return
            body = self._read_capped(MAX_PAYLOAD_SIZE)
            sess = None if body is None else verify_session(self.headers.get(qm.SESSION_HEADER),
                                                            _bare(self.client_address[0]), "POST", self.path, body)
            if sess is None:
                self._silent()
                return
            self._session = sess
            self.rfile = io.BytesIO(body)       # the handlers below read the body as before
            TELEMETRY.inc("p2p_session_requests")
        self._dispatch_post()

    def reject_mesh(self, their_mesh):
        """403 before any parsing/verification/storage. The body is drained unread (capped) so the
        client gets the response instead of a connection reset."""
        log_mesh_reject_once(self.client_address[0], their_mesh, "P2P sync")
        TELEMETRY.inc("p2p_rejected_mesh")
        try:
            remaining = min(int(self.headers.get("Content-Length", 0) or 0), MAX_PAYLOAD_SIZE)
        except ValueError:
            remaining = 0
        while remaining > 0:
            chunk = self.rfile.read(min(remaining, 65536))
            if not chunk:
                break
            remaining -= len(chunk)
        body = json.dumps({"status": "ERROR",
                           "message": f"Mesh mismatch or missing {MESH_HEADER} header"}).encode("utf-8")
        self.send_response(403)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json_reply(self, status_code: int, obj: dict):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except Exception:
            pass

    def _p2p_v821(self):
        """v8.21.0 peer endpoints. Mesh header first; hello is open to any same-mesh node (signed),
        the rest only to known peers (discovered, OMNI_SYNC_PEERS, radio/manual, or a fresh hello)."""
        their_mesh = self.headers.get(MESH_HEADER)
        if not self._mesh_ok(their_mesh):
            self.reject_mesh(their_mesh)
            return
        ip = self.client_address[0]
        if self.path != "/p2p/hello" and not self._known_peer(ip):
            _deny(self, 403, "say /p2p/hello first (signed by your node key)")
            return
        try:
            n = int(self.headers.get("Content-Length", 0) or 0)
        except ValueError:
            n = -1
        if n <= 0 or n > 64 * 1024:
            _deny(self, 413, "body missing or too large")
            return
        try:
            data = json.loads(self.rfile.read(n).decode("utf-8"))
        except Exception as e:
            self._json_reply(400, {"status": "ERROR", "message": f"Bad Request: {e}"})
            return
        if self.path == "/p2p/hello":
            resp, code = accept_hello(data, ip)
        elif self.path == "/p2p/dialback":
            resp, code = answer_dialback(data, ip)
        elif self.path == "/p2p/signal/send":
            resp, code = signal_send(data, forward=False)      # one hop: never re-forwarded
        elif self.path == "/p2p/relay/cred":
            resp, code = answer_relay_cred(data)
        else:
            q = data.get("query") if isinstance(data, dict) else None
            resp, code = signal_poll(q, pull=False) if isinstance(q, str) else (
                {"status": "ERROR", "message": "'query' must be the signed poll query string"}, 400)
        self._json_reply(code, resp)

    def _dispatch_post(self):
        asset_match = re.fullmatch(r"/p2p/assets/([0-9a-f]{64})", self.path)
        if asset_match:
            their_mesh = self.headers.get(MESH_HEADER)
            if not self._mesh_ok(their_mesh):
                self.reject_mesh(their_mesh)
                return
            if not self._known_peer(self.client_address[0]):
                _deny(self, 403, "asset writes are only accepted from known peers on this mesh")
                return
            raw = self._read_capped(ASSET_MAX_BYTES)
            if raw is None or not raw:
                _deny(self, 413, "asset body missing or too large")
                return
            sha = asset_match.group(1)
            if not _cache_asset_bytes(sha, raw):
                self._json_reply(400, {"status": "ERROR", "message": "asset SHA-256 does not match content"})
                return
            self._json_reply(201, {"status": "OK", "sha256": sha, "size": len(raw)})
            return
        if self.path in ("/p2p/reconcile", "/p2p/events"):
            # Catch-up sync (v8.8.0). Mesh first (403, unread), then only loopback / known peers (403):
            # the same hosts live relay already pushes every event to. Nothing here writes to the DB.
            their_mesh = self.headers.get(MESH_HEADER)
            if not self._mesh_ok(their_mesh):
                self.reject_mesh(their_mesh)
                return
            if not self._known_peer(self.client_address[0]):
                TELEMETRY.inc("catchup_denied_unknown_peer")
                _deny(self, 403, "catch-up is only served to known peers on this mesh")
                return
            try:
                content_len = int(self.headers.get("Content-Length", 0) or 0)
            except ValueError:
                content_len = -1
            if content_len <= 0 or content_len > MAX_PAYLOAD_SIZE:
                _deny(self, 413, "body missing or too large (max 5MB)")
                return
            try:
                data = json.loads(self.rfile.read(content_len).decode("utf-8"))
            except Exception as e:
                self._json_reply(400, {"status": "ERROR", "message": f"Bad Request: {e}"})
                return
            handler = answer_reconcile if self.path == "/p2p/reconcile" else answer_events
            try:
                resp_data, status_code = handler(data)
            except Exception as e:
                resp_data, status_code = {"status": "ERROR", "message": f"catch-up failed: {e}"}, 500
            TELEMETRY.inc("catchup_served_reconcile" if self.path == "/p2p/reconcile" else "catchup_served_events")
            self._json_reply(status_code, resp_data)
            return
        if self.path == "/p2p/encounter":
            # v8.29.0. Mesh first (403, unread), then known peers only, small body.
            their_mesh = self.headers.get(MESH_HEADER)
            if not self._mesh_ok(their_mesh):
                self.reject_mesh(their_mesh)
                return
            if not self._known_peer(self.client_address[0]):
                _deny(self, 403, "encounters are only answered for discovered peers on this mesh")
                return
            raw = self._read_capped(ENCOUNTER_BODY_MAX)
            if raw is None:
                _deny(self, 413, "body missing or too large")
                return
            try:
                data = json.loads(raw.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                self._json_reply(400, {"status": "ERROR", "message": "body must be JSON"})
                return
            try:
                resp, code = answer_encounter(data, self.client_address[0])
            except Exception as e:
                resp, code = {"status": "ERROR", "message": f"encounter failed: {type(e).__name__}"}, 500
            self._json_reply(code, resp)
            return
        if self.path in ("/p2p/hello", "/p2p/dialback", "/p2p/signal/send", "/p2p/signal/poll", "/p2p/relay/cred"):
            self._p2p_v821()
            return
        if self.path == "/p2p/sync":
            their_mesh = self.headers.get(MESH_HEADER)
            if not self._mesh_ok(their_mesh):
                self.reject_mesh(their_mesh)
                return
            content_len = int(self.headers.get("Content-Length", 0))
            if content_len > MAX_PAYLOAD_SIZE:
                self.send_error(413, "Payload Too Large (Max 5MB)")
                return

            post_body = self.rfile.read(content_len).decode("utf-8") if content_len > 0 else "{}"
            origin_ip = self.client_address[0]
            TELEMETRY.inc("p2p_sync_requests")

            try:
                data = json.loads(post_body)
                resp_data, status_code = process_and_store_event(data, origin_peer=origin_ip)
                body = json.dumps(resp_data).encode("utf-8")
                self.send_response(status_code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                try:
                    self.wfile.write(body)
                except Exception:
                    pass
            except Exception as e:
                self.send_error(400, f"Bad Request: {e}")
        else:
            self.send_error(404, "Endpoint Not Found")

WAN = None

def main():
    global WAN
    force_utf8_console()
    db_file = init_db()
    print("==================================================================")
    print(f"OMNIVERSE LIVE LOCAL DAEMON ENGINE [v{VERSION} - Hardened Spine]")
    print("==================================================================")
    print(f"[✓] Node ID Initialized:  {STATE.node_id}")
    print(f"[✓] Mesh ID ({MESH_ID_ENV}):  {STATE.mesh_id}  (peers on other meshes are ignored / 403)")
    print(f"[✓] Local Subnet IP:      {LOCAL_IP}")
    print(f"[✓] SQLite WAL Event DB:  {db_file}")
    print(f"[✓] Telemetry API Bound:  http://{IPC_HOST}:{TELEMETRY_PORT}/api/v1/telemetry/node-health")
    print(f"[✓] Local IPC Event API:  http://{IPC_HOST}:{CONTINUITY_IPC_PORT}/api/events/append")
    print(f"[✓] Local IPC Event Feed: http://{IPC_HOST}:{CONTINUITY_IPC_PORT}/api/events/feed?limit=50")
    print(f"[✓] Bug Reports:          POST http://{IPC_HOST}:{CONTINUITY_IPC_PORT}/api/bugs/report  (list: GET /api/bugs/list)")
    print(f"[✓] Omni Credits (TEST):  GET http://{IPC_HOST}:{CONTINUITY_IPC_PORT}/api/credits/balance?pubkey=  "
          f"(loopback only, fee {TREASURY_FEE_BPS} bps)")
    turn_on = bool(os.environ.get(TURN_URLS_ENV, "").strip() and os.environ.get(TURN_SECRET_ENV, "").strip())
    print(f"[✓] OmniCast signaling:   POST http://{IPC_HOST}:{CONTINUITY_IPC_PORT}/api/signal/send  (poll: GET /api/signal/poll; "
          f"memory only, {int(SIGNAL_TTL_S)}s TTL; ICE: {'STUN + TURN' if turn_on else 'STUN only (set OMNI_TURN_URLS + OMNI_TURN_SECRET for TURN)'})")
    print(f"[✓] Telemetry summary:    GET http://{IPC_HOST}:{CONTINUITY_IPC_PORT}/api/telemetry/summary  (aggregates only)")
    print(f"[✓] P2P Sync Server Bound: http://{P2P_HOST}:{P2P_SYNC_PORT}/p2p/sync")
    print(f"[✓] UDP Subnet Discovery: Listening on port {UDP_DISCOVERY_PORT}...")
    if STATE.trusted_keys is None:
        print(f"[!] WARNING: {TRUSTED_KEYS_ENV} not set: ANY validly signed peer event is accepted.")
    else:
        print(f"[✓] Trusted-keys allowlist: {len(STATE.trusted_keys)} key(s); others get 403")
    qs = quiet_status()
    if STATE.quiet_mode == "off":
        print(f"[✓] Quiet mesh: off ({qm.MODE_ENV}=off): open beacons, :5005 answers as before, no pairing")
    elif qs["active"]:
        print(f"[✓] Quiet mesh: ON ({qs['paired']} paired device(s)). Beacons carry only a rotating token; "
              f":5005 closes silently for anyone who isn't paired or allowlisted")
    else:
        print(f"[✓] Quiet mesh: {STATE.quiet_mode}, no paired devices yet: open beacons as before. "
              f"Pair a device (POST /api/pair/offer) to go quiet")
    if HUB_REMOTE:
        hosts = hub_listen_hosts()
        addrs = [HUB_BIND] if HUB_BIND != "0.0.0.0" else [a for a in (tailscale_ip(), LOCAL_IP) if a and a != "127.0.0.1"]
        print(f"[✓] REMOTE HUB ON ({HUB_REMOTE_ENV}=1): app endpoints listen on {', '.join(hosts)}")
        for a in dict.fromkeys(addrs):
            tag = "  (Tailscale)" if a.startswith("100.") else ""
            print(f"    -> http://{a}:{CONTINUITY_IPC_PORT}/api/events/feed  +  http://{a}:{TELEMETRY_PORT}/api/v1/telemetry/node-health{tag}")
        print(f"[✓] Remote hub token ({hub_token_path()}): {STATE.hub_token}")
        print("    Remote requests need 'Authorization: Bearer <token>'; remote posts must be signed by the phone.")
    else:
        print(f"[✓] Remote hub: off (set {HUB_REMOTE_ENV}=1 and {HUB_BIND_ENV}=<ip> to serve another phone)")
    peers_txt = ", ".join(f"{h}:{p}" for h, p in STATE.sync_peers) or "none (discovery only)"
    interval = _env_float(CATCHUP_INTERVAL_ENV, 60.0)
    print(f"[✓] Catch-up sync (negentropy v1): /p2p/reconcile + /p2p/events; static peers ({SYNC_PEERS_ENV}): {peers_txt}; "
          f"every {int(interval)}s" if interval > 0 else "[✓] Catch-up sync: startup + new peers only (interval 0)")
    print(f"[✓] Event time format: {'legacy float timestamp' if LEGACY_FLOAT_TS else 'int-ms ts'} for events this node stamps")
    print("------------------------------------------------------------------", flush=True)  # show in daemon.log now

    BLE_NEARBY.set_own(STATE.node_id)
    BLE_MET.bind(ble_met_path())
    for _host, _port, _nid in BLE_MET.dial_targets():   # re-register endpoints met before this restart
        try:
            add_radio_peer({"host": _host, "port": _port, "transport": "ble", "node_hash": _nid})
        except Exception:
            pass
    t1 = threading.Thread(target=udp_discovery_broadcaster, daemon=True)
    t2 = threading.Thread(target=udp_discovery_listener, daemon=True)
    t3 = threading.Thread(target=catchup_loop, daemon=True)
    # Bind in the main thread so a bad OMNI_HUB_BIND fails loudly instead of in a dead thread.
    servers = []
    for host in hub_listen_hosts():
        servers.append(bind_server(host, TELEMETRY_PORT, TelemetryHandler))
        servers.append(bind_server(host, CONTINUITY_IPC_PORT, ContinuityIPCHandler))
    servers.append(bind_server(P2P_HOST, P2P_SYNC_PORT, P2PSyncHandler, cls=P2PServer))
    _p2p6 = bind_p2p_ipv6(P2P_SYNC_PORT, P2PSyncHandler)
    if _p2p6 is not None:
        servers.append(_p2p6)
        print(f"[✓] P2P Sync Server Bound (IPv6, for Wi-Fi Aware): http://[::]:{P2P_SYNC_PORT}/p2p/sync")

    t1.start()
    t2.start()
    for srv in servers:
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    t3.start()   # after the servers are up, so peers can reconcile back with us
    WAN = omni_wan.WanProbe(P2P_SYNC_PORT, lambda: LOCAL_IP, catchup_peers, request_dialback)
    threading.Thread(target=WAN.run_forever, name="omni-wan", daemon=True).start()
    print(f"[✓] Internet check (v8.21.0): STUN + UPnP {'on' if WAN.upnp_on else 'off (OMNI_UPNP=0)'} + dial-back; "
          f"see node-health 'wan'", flush=True)
    if relay_mode_default():
        relay_set_enabled(True)
    else:
        print(f"[✓] Relay (v8.22.0): off ({RELAY_ENV}=on, or Omni Node > Relay calls, to turn it on)", flush=True)

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[✓] Live daemon shut down cleanly.")
        sys.exit(0)

if __name__ == "__main__":
    main()
