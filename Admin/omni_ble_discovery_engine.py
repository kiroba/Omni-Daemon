#!/usr/bin/env python3
"""
==============================================================================
OMNIVERSE BLE DISCOVERY ENGINE [v2.1.0] - daemon v8.32.0 (+ encounter frame, v8.35.0)
==============================================================================
Proximity discovery over Bluetooth Low Energy, wired into the live daemon.

NO STABLE IDENTIFIER IS EVER BROADCAST. The Omni Node Android app (NodeRadio.kt)
advertises service UUID 0xFFA0 whose service data is a rotating resolvable
token (frame version 0x02, see RPA_* below): only a paired peer, holding the
pairing's mesh key, can tell whose it is; to anyone else it is 20 random bytes
that change every ~15 minutes along with the Bluetooth random address. (Until
v8.35.0 the frame was the first 16 bytes of the node key - trackable - and that
frame is now refused.)

Trust model, same as every other discovery surface in the daemon:
- A BLE sighting is a HINT, never a peer. It carries no address and proves
  little; once resolved it says "this paired node was near".
- Peers are still made the usual ways only: signed UDP beacons, quiet-mesh
  pairing, radio peers with an address (Wi-Fi Aware), WAN dial-out.
- Privacy: the registry stores only resolved PAIRED peers (16-byte key prefix
  hex, in memory) and sighting times. Unresolved tokens are counted, never kept.

Who reports sightings: the phone's radio layer (NodeRadio) sees BLE
advertisements the Python daemon cannot reach on Android; it hands them to
the loopback endpoint POST :5000/api/ble/nearby with the local token.
Desktop daemons simply report an empty registry (no BLE stack, no server
code path) - BLE is a phone/edge transport, relays do not need it.

The registry is in-memory and bounded (MAX_NEARBY), pruned on read past
NEARBY_TTL_S - consistent with the daemon's no-logs posture: nothing about
proximity is ever written to disk.

Introductions (v8.33.0): a sighting stays a hint, but a completed GATT
exchange is more than a sighting - the peer hands over its full public key,
its mesh and name, its current endpoints, and a signed hello (the
omni.p2p.hello.v1 bytes). The daemon verifies that signature
(omni_live_daemon_server.ble_met_report) and only then records the meeting
in BleMetStore below: full key -> name + endpoints, written to disk
(~/.omni/ble_met.json, same posture as paired_peers.json) so a meeting
survives restarts and never expires on the 120 s radio-peer TTL. The stored
endpoints join the catch-up dial set for MET_DIAL_WINDOW_S after the
meeting, so when an IP path appears the two nodes sync without anyone
re-doing the introduction.
==============================================================================
"""

import hashlib
import hmac
import json
import secrets
import struct
import threading
import time
from pathlib import Path

OMNI_BLE_SERVICE_UUID = 0xFFA0          # matches NodeRadio SERVICE_UUID 0000FFA0-...
KEY_PREFIX_BYTES = 16                   # registry key: first 16 bytes of a RESOLVED paired peer key (never on air)
NEARBY_TTL_S = 90.0                     # NodeRadio BLE_FRESH_MS: a sighting stays "nearby" 90 s
MAX_NEARBY = 256                        # hard bound, oldest evicted first
MAX_MET = 512                           # hard bound on stored introductions, least-recently-met evicted
MET_DIAL_WINDOW_S = 24 * 3600.0         # a met node's endpoints join catch-up dials for a day
_HEX = set("0123456789abcdef")


def key_prefix_hex(node_id: str) -> str:
    """First 16 bytes of a node id (public key hex) as 32 lowercase hex chars.
    Mirrors NodeRadio.keyPrefix(): non-hex characters are dropped, short
    keys are zero-padded on the right."""
    clean = "".join(c for c in str(node_id or "").lower() if c in _HEX)
    return clean[: KEY_PREFIX_BYTES * 2].ljust(KEY_PREFIX_BYTES * 2, "0")


# ---- 0xFFA0 resolvable private token (daemon v8.35.0) -----------------------------------------
# The 0xFFA0 advert used to carry the first 16 bytes of the node key: a stable id anyone could track.
# It now carries a rotating token only paired peers can resolve, like a BLE resolvable private
# address. Frame (20 bytes of service data, legacy budget: flags 3 + UUID list 4 + service data
# 2+2+20 = 31):
#     version (0x02) || nonce (4 random bytes) || RPA_SLOTS x tag (5 bytes)
#     tag = HMAC-SHA256(K, version || period (u64 BE) || nonce || advertiser public key)[:5]
#     K   = HKDF-SHA256(ikm = the pairing's mesh key, salt = "", info = "OMNI_BLE_RPA_V1")
# One slot per paired peer's key (up to RPA_SLOTS, a different window of them each period when there
# are more), the rest random, slots shuffled: the frame is always 20 bytes of noise to a stranger and
# never says how many pairings there are. A resolver tries each paired key over the current and the
# previous period; binding the advertiser key into the tag means a node never resolves its own advert
# as its peer's. A frame from an older period stops resolving after RPA_GRACE_PERIODS (replays fail).
# The legacy 16-byte key-prefix frame has no version byte and is refused outright (fail closed).
RPA_FRAME_VERSION = 0x02
RPA_NONCE_BYTES = 4
RPA_TAG_BYTES = 5
RPA_SLOTS = 3
RPA_FRAME_BYTES = 1 + RPA_NONCE_BYTES + RPA_SLOTS * RPA_TAG_BYTES      # 20
RPA_PERIOD_S = 900                      # ~15 minutes
RPA_JITTER_S = 90                       # each rotation lands 0..90 s after the period boundary
RPA_GRACE_PERIODS = 1                   # accept the current and the previous period only
RPA_HKDF_INFO = b"OMNI_BLE_RPA_V1"
OMNI_BLE_SERVICE_UUID_STR = "0000FFA0-0000-1000-8000-00805F9B34FB"


def rpa_key(mesh_key: bytes) -> bytes:
    """HKDF-SHA256 (RFC 5869, empty salt, one block) of a pairing's mesh key, domain-separated."""
    prk = hmac.new(b"\x00" * 32, bytes(mesh_key), hashlib.sha256).digest()
    return hmac.new(prk, RPA_HKDF_INFO + b"\x01", hashlib.sha256).digest()


def rpa_period(now: float = None) -> int:
    return int((time.time() if now is None else now) // RPA_PERIOD_S)


def _tag(key: bytes, period: int, nonce: bytes, advertiser_id: str) -> bytes:
    msg = bytes([RPA_FRAME_VERSION]) + struct.pack(">Q", period) + nonce + bytes.fromhex(advertiser_id)
    return hmac.new(key, msg, hashlib.sha256).digest()[:RPA_TAG_BYTES]


def rpa_pick_keys(keys: list, period: int) -> list:
    """The paired keys this period's frame covers: all of them up to RPA_SLOTS, else a window that
    moves every period so each peer gets a slot at least every ceil(n / RPA_SLOTS) periods."""
    if len(keys) <= RPA_SLOTS:
        return list(keys)
    start = (period * RPA_SLOTS) % len(keys)
    return [keys[(start + i) % len(keys)] for i in range(RPA_SLOTS)]


def build_rpa_frame(keys: list, own_id: str, period: int, nonce: bytes = None) -> bytes:
    """20-byte 0xFFA0 service data for `period`. `keys` are rpa_key()s of the pairings (sorted the
    same way every call). Never contains a byte of own_id. Raises ValueError with no keys: a node
    with nobody to resolve it does not advertise at all."""
    if not keys:
        raise ValueError("no paired key: nothing to advertise")
    nonce = secrets.token_bytes(RPA_NONCE_BYTES) if nonce is None else bytes(nonce)
    if len(nonce) != RPA_NONCE_BYTES:
        raise ValueError("bad nonce")
    slots = [_tag(k, period, nonce, own_id) for k in rpa_pick_keys(keys, period)]
    while len(slots) < RPA_SLOTS:
        slots.append(secrets.token_bytes(RPA_TAG_BYTES))
    order = sorted(range(RPA_SLOTS), key=lambda _: secrets.randbits(32))
    return bytes([RPA_FRAME_VERSION]) + nonce + b"".join(slots[i] for i in order)


def parse_rpa_frame(data):
    """bytes of a version-2 0xFFA0 frame (from bytes or hex), or None. Exactly 20 bytes, version 2."""
    if isinstance(data, str):
        try:
            data = bytes.fromhex(data.strip())
        except ValueError:
            return None
    if not isinstance(data, (bytes, bytearray)) or len(data) != RPA_FRAME_BYTES or data[0] != RPA_FRAME_VERSION:
        return None
    return bytes(data)


def resolve_rpa_frame(data, candidates, now: float = None, grace: int = RPA_GRACE_PERIODS):
    """The peer id whose paired key made this frame, or None. `candidates` is [(peer_id_hex, rpa_key)].
    Tries the current period and `grace` earlier ones, so a frame from an older period (a replay) or
    from a stranger resolves to nothing."""
    frame = parse_rpa_frame(data)
    if frame is None:
        return None
    nonce = frame[1:1 + RPA_NONCE_BYTES]
    slots = [frame[1 + RPA_NONCE_BYTES + i * RPA_TAG_BYTES: 1 + RPA_NONCE_BYTES + (i + 1) * RPA_TAG_BYTES]
             for i in range(RPA_SLOTS)]
    cur = rpa_period(now)
    for period in range(cur, cur - grace - 1, -1):
        for peer_id, key in candidates:
            try:
                t = _tag(key, period, nonce, peer_id)
            except ValueError:
                continue
            if any(hmac.compare_digest(t, s) for s in slots):
                return peer_id
    return None


class RpaAdvert:
    """This node's current 0xFFA0 frame. A new nonce (and tag set) each period, switched over at the
    boundary plus 0..RPA_JITTER_S of random jitter, or at once when the set of paired keys changes.
    The radio layer restarts its advertisement whenever the frame changes, so the Bluetooth random
    address rotates in step with the token. Thread-safe; nothing here is logged or saved."""

    def __init__(self):
        self._lock = threading.Lock()
        self._frame = b""
        self._period = None
        self._keys_fp = b""
        self._switch_at = 0.0
        self.rotations = 0

    def current(self, own_id: str, keys: list, now: float = None) -> dict:
        now = time.time() if now is None else now
        fp = hashlib.sha256(b"".join(keys)).digest() if keys else b""
        with self._lock:
            if not keys:
                self._frame, self._period, self._keys_fp, self._switch_at = b"", None, b"", 0.0
                return {"frame": b"", "expires_in_s": float(RPA_PERIOD_S)}
            period = rpa_period(now)
            if self._period is None or fp != self._keys_fp or now >= self._switch_at:
                self._frame = build_rpa_frame(keys, own_id, period)
                self._period, self._keys_fp = period, fp
                jitter = secrets.randbelow(RPA_JITTER_S * 1000) / 1000.0
                self._switch_at = (period + 1) * RPA_PERIOD_S + jitter
                self.rotations += 1
            return {"frame": self._frame, "expires_in_s": round(max(0.0, self._switch_at - now), 1)}


# ---- BLE encounters (daemon v8.35.0) --------------------------------------------------------
# A SEPARATE advertisement from the 0xFFA0 key-prefix one above: service UUID 0xFFA3 whose
# service data is one frame-version byte followed by the 16 raw bytes of the daemon's rotating
# encounter id (the same random `enc` the open UDP beacon carries, rotating every 15 min). It
# carries NO key bytes, node id, name or device data. Legacy 31-byte budget: flags (3) +
# 16-bit service UUID list (4) + service data (2 + 2 + 17) = 28 bytes.
ENC_SERVICE_UUID = 0xFFA3
ENC_SERVICE_UUID_STR = "0000FFA3-0000-1000-8000-00805F9B34FB"
ENC_FRAME_VERSION = 0x01
ENC_ID_BYTES = 16
ENC_FRAME_BYTES = 1 + ENC_ID_BYTES


def encode_enc_service_data(enc_hex: str) -> bytes:
    """Service-data bytes for UUID 0xFFA3: version byte + the 16-byte encounter id."""
    raw = bytes.fromhex(str(enc_hex))
    if len(raw) != ENC_ID_BYTES:
        raise ValueError("encounter id must be 16 bytes (32 hex)")
    return bytes([ENC_FRAME_VERSION]) + raw


def decode_enc_service_data(data) -> str | None:
    """The encounter id (32 lowercase hex) from 0xFFA3 service data, or None. Exactly one
    version-1 frame is accepted; anything else (other versions, wrong length) is refused, so a
    future frame format can't be misread as an id."""
    if isinstance(data, str):
        try:
            data = bytes.fromhex(data)
        except ValueError:
            return None
    if not isinstance(data, (bytes, bytearray)) or len(data) != ENC_FRAME_BYTES or data[0] != ENC_FRAME_VERSION:
        return None
    return bytes(data[1:]).hex()


class BleNearbyRegistry:
    """In-memory sightings: key prefix -> last-seen seconds. Thread-safe."""

    def __init__(self, own_node_id: str = "", ttl_s: float = NEARBY_TTL_S, max_entries: int = MAX_NEARBY):
        self._lock = threading.Lock()
        self._seen: dict[str, float] = {}
        self._own = key_prefix_hex(own_node_id) if own_node_id else None
        self._ttl = float(ttl_s)
        self._max = int(max_entries)
        self.reports = 0          # accepted sighting reports since start
        self.rejected = 0         # refused reports (bad shape, own key, stale)

    def set_own(self, node_id: str):
        with self._lock:
            self._own = key_prefix_hex(node_id)

    def note(self, prefix_hex, ts: float = None) -> bool:
        """Record one sighting. Returns False (and counts a reject) for a
        malformed prefix or for this node's own advertisement."""
        if not isinstance(prefix_hex, str):
            self.rejected += 1
            return False
        p = prefix_hex.strip().lower()
        if len(p) != KEY_PREFIX_BYTES * 2 or any(c not in _HEX for c in p):
            self.rejected += 1
            return False
        with self._lock:
            if p == self._own:
                self.rejected += 1
                return False
            self._seen[p] = time.time() if ts is None else float(ts)
            self.reports += 1
            if len(self._seen) > self._max:      # evict oldest first
                for k in sorted(self._seen, key=self._seen.get)[: len(self._seen) - self._max]:
                    del self._seen[k]
            return True

    def _pruned(self, now: float) -> dict:
        return {k: v for k, v in self._seen.items() if now - v < self._ttl}

    def snapshot(self, now: float = None) -> dict:
        """node-health / telemetry shape: hashes only, freshest first."""
        now = time.time() if now is None else now
        with self._lock:
            fresh = self._pruned(now)
            self._seen = fresh
            items = sorted(fresh.items(), key=lambda kv: -kv[1])
            return {
                "nearby": len(items),
                "prefixes": [k for k, _ in items[:32]],
                "last_seen_ago_s": None if not items else round(max(0.0, now - items[0][1]), 1),
                "reports": self.reports,
                "rejected": self.rejected,
            }


class BleMetStore:
    """Persistent introductions verified over BLE: full node id -> record.

    Records are created ONLY from signature-verified introductions (the
    verification lives in the daemon server; this class just stores). A
    record holds the peer's mesh, display name and the endpoints it
    advertised at the meeting. Unlike radio peers there is no freshness
    TTL: a meeting is a durable fact, like a pairing. Endpoints are offered
    as dial targets for MET_DIAL_WINDOW_S after the last meeting - long
    enough for an IP path to appear, short enough that a stale address is
    not dialed forever.
    """

    def __init__(self, path=None, max_entries: int = MAX_MET):
        self._lock = threading.Lock()
        self._met: dict[str, dict] = {}
        self._max = int(max_entries)
        self._path: Path | None = None
        self.accepted = 0          # verified introductions recorded since start
        self.rejected = 0          # refused introductions since start (counted by the server)
        if path:
            self.bind(path)

    def bind(self, path):
        """Attach the on-disk store (called once at daemon startup)."""
        with self._lock:
            self._path = Path(path) if path else None
            self._load_locked()

    def _load_locked(self):
        if not self._path:
            return
        try:
            raw = json.loads(self._path.read_text(encoding="utf-8"))
            rows = raw.get("met") if isinstance(raw, dict) else None
            for r in rows or []:
                if isinstance(r, dict) and isinstance(r.get("node_id"), str):
                    self._met[r["node_id"].lower()] = r
        except Exception:
            pass      # a corrupt store must never stop the daemon; meetings re-happen

    def _save_locked(self):
        if not self._path:
            return
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self._path.with_name(self._path.name + ".tmp")
            rows = sorted(self._met.values(), key=lambda r: r.get("last_met", 0))
            tmp.write_text(json.dumps({"version": 1, "met": rows}, indent=1), encoding="utf-8")
            tmp.replace(self._path)
        except Exception:
            pass

    def record(self, node_id: str, mesh_id: str, name: str, endpoints: list, ts: float = None) -> dict:
        """Store (or refresh) one verified introduction. Returns the record."""
        now = time.time() if ts is None else float(ts)
        nid = str(node_id).lower()
        with self._lock:
            old = self._met.get(nid)
            rec = {"node_id": nid, "mesh_id": mesh_id, "name": name,
                   "endpoints": list(endpoints),
                   "first_met": old["first_met"] if old else now,
                   "last_met": now}
            self._met[nid] = rec
            self.accepted += 1
            if len(self._met) > self._max:      # evict least-recently-met first
                for k in sorted(self._met, key=lambda k: self._met[k]["last_met"])[: len(self._met) - self._max]:
                    del self._met[k]
            self._save_locked()
            return dict(rec)

    def get(self, node_id: str) -> dict | None:
        with self._lock:
            r = self._met.get(str(node_id).lower())
            return dict(r) if r else None

    def count(self) -> int:
        with self._lock:
            return len(self._met)

    def dial_targets(self, now: float = None, window_s: float = MET_DIAL_WINDOW_S) -> list:
        """[(host, port, node_id)] from meetings inside the dial window."""
        now = time.time() if now is None else now
        out = []
        with self._lock:
            for rec in self._met.values():
                if now - rec.get("last_met", 0) > window_s:
                    continue
                for ep in rec.get("endpoints") or []:
                    out.append((ep["host"], int(ep["port"]), rec["node_id"]))
        return out

    def snapshot(self) -> dict:
        """node-health / telemetry shape: key prefixes only, freshest first."""
        with self._lock:
            items = sorted(self._met.values(), key=lambda r: -r.get("last_met", 0))
            return {"count": len(items),
                    "prefixes": [key_prefix_hex(r["node_id"]) for r in items[:32]],
                    "accepted": self.accepted,
                    "rejected": self.rejected}


if __name__ == "__main__":
    demo, peer = "b0ad355fd5e6aa11" + "22" * 24, "cc" * 32
    k = rpa_key(b"\x07" * 32)
    frame = build_rpa_frame([k], demo, rpa_period())
    print(f"service data: {len(frame)} bytes, version {frame[0]}")
    print("peer resolves it:", resolve_rpa_frame(frame, [(demo, k)]) == demo)
    print("stranger does not:", resolve_rpa_frame(frame, [(demo, rpa_key(b"\x08" * 32))]) is None)
