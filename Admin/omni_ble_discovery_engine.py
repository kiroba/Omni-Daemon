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

Introductions (v8.33.0; handshake v8.36.0, see BleIntro): a sighting stays a
hint, but a completed GATT handshake - mutual pairing proof first, then the
introductions sealed under a session key - is more than a sighting: the peer
hands over its full public key,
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

import base64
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


def hkdf32(ikm: bytes, info: bytes, salt: bytes = b"") -> bytes:
    """HKDF-SHA256 (RFC 5869), one 32-byte block."""
    prk = hmac.new(salt or b"\x00" * 32, bytes(ikm), hashlib.sha256).digest()
    return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()


def rpa_key(mesh_key: bytes, info: bytes = None) -> bytes:
    """HKDF-SHA256 (RFC 5869, empty salt, one block) of a pairing's mesh key, domain-separated.
    `info` defaults to the BLE label; Wi-Fi Aware uses AWARE_HKDF_INFO so the two tokens never match."""
    if info is not None and info != RPA_HKDF_INFO:
        return hkdf32(mesh_key, info)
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


# ---- Wi-Fi Aware token (daemon v8.36.0) ------------------------------------------------------
# The Aware publish used to carry {"h": node key}. Its service-specific info now carries the same kind of
# rotating resolvable frame as 0xFFA0, keyed by a separate HKDF label so a BLE token and an Aware token of
# the same node are unlinkable. Known peers resolve it; to anyone else it is random bytes.
AWARE_HKDF_INFO = b"OMNI_AWARE_RPA_V1"


def aware_key(mesh_key: bytes) -> bytes:
    return rpa_key(mesh_key, AWARE_HKDF_INFO)


# ---- Wi-Fi Aware data-path passphrase (daemon v8.36.1) ---------------------------------------
# Until v8.36.0 every Node built its Aware data path with one app-wide passphrase, so anyone holding
# the APK could join a Node's data path. Now the passphrase is per pairing and per session:
#   Kp   = HKDF-SHA256(pairing mesh key, info "OMNI_AWARE_PSK_V1")
#   OKM  = HKDF-SHA256(Kp, salt = min(tA, tB) || max(tA, tB), info "OMNI_AWARE_PSK_V1/session")
#   pass = base64url(OKM) without padding (43 ASCII chars; Android wants 8-63)
# tA / tB are the two peers' rotating Aware tokens (each carries a fresh random nonce per rotation), so
# both sides derive the same value, every rotation gives a new one, and nobody without the pairing's
# mesh key can derive it. There is no shared fallback: an unresolved peer gets no passphrase at all.
AWARE_PSK_HKDF_INFO = b"OMNI_AWARE_PSK_V1"


def aware_psk_key(mesh_key: bytes) -> bytes:
    return hkdf32(mesh_key, AWARE_PSK_HKDF_INFO)


def aware_passphrase(mesh_key: bytes, token_a, token_b) -> str:
    """The Wi-Fi Aware passphrase for one pairing and one pair of tokens (order-independent).
    Raises ValueError for a missing key, a malformed token or two equal tokens. Never log the result."""
    if not isinstance(mesh_key, (bytes, bytearray)) or len(mesh_key) != 32:
        raise ValueError("no pairing key")
    a, b = parse_rpa_frame(token_a), parse_rpa_frame(token_b)
    if a is None or b is None or a == b:
        raise ValueError("bad tokens")
    lo, hi = sorted((a, b))
    okm = hkdf32(aware_psk_key(bytes(mesh_key)), AWARE_PSK_HKDF_INFO + b"/session", salt=lo + hi)
    return base64.urlsafe_b64encode(okm).rstrip(b"=").decode("ascii")


# ---- GATT introduction handshake (daemon v8.36.0) --------------------------------------------
# Until v8.35.0 the GATT characteristic handed a plain signed introduction (full node key) to any device
# that connected. Now nothing identifying moves before both sides prove the pairing:
#   M1 client->server  V | 01 | nc (16)                       fresh client nonce
#   M2 server->client  V | 02 | ns (16)                       fresh server nonce
#   M3 client->server  V | 03 | HMAC(Ki, "client" | V | nc | ns)          client proves first
#   M4 server->client  V | 04 | HMAC(Ki, "server" | V | nc | ns) | AEAD_s(server introduction)
#   M5 client->server  V | 05 | AEAD_c(client introduction)
# Ki = HKDF(pairing mesh key, "OMNI_BLE_INTRO_V1"); the session key = HKDF(Ki, salt nc|ns, label|"session"),
# AES-GCM with a direction byte as nonce (the key is unique per session). The server tries each pairing's Ki
# against M3, so it learns WHICH pairing only from a valid proof; a stranger gets ns (random) and is closed.
# Seen nonces are refused (replay), sessions expire, and new server sessions are rate-limited. V is
# INTRO_VERSION; anything else (an older plain-read peer, a future one) is refused: fail closed.
INTRO_VERSION = 0x03
INTRO_HKDF_INFO = b"OMNI_BLE_INTRO_V1"
INTRO_NONCE_BYTES = 16
INTRO_PROOF_BYTES = 32
INTRO_MAX_PAYLOAD = 1024
INTRO_SESSION_TTL_S = 30.0
INTRO_MAX_SESSIONS = 8
INTRO_RATE_BURST = 6
INTRO_RATE_PER_S = 0.1                 # one new server session per 10 s after the burst
INTRO_SEEN_MAX = 4096
M_HELLO, M_CHALLENGE, M_PROOF, M_ACCEPT, M_FINISH = 1, 2, 3, 4, 5


def intro_key(mesh_key: bytes) -> bytes:
    return hkdf32(mesh_key, INTRO_HKDF_INFO)


def _intro_proof(k: bytes, who: bytes, nc: bytes, ns: bytes) -> bytes:
    return hmac.new(k, INTRO_HKDF_INFO + b"/" + who + bytes([INTRO_VERSION]) + nc + ns, hashlib.sha256).digest()


def _session_key(k: bytes, nc: bytes, ns: bytes) -> bytes:
    return hkdf32(k, INTRO_HKDF_INFO + b"/session", salt=nc + ns)


def _aead(key: bytes, direction: int, mtype: int, data: bytes, seal: bool) -> bytes:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    nonce = bytes([direction]) + b"\x00" * 11
    aad = bytes([INTRO_VERSION, mtype])
    return AESGCM(key).encrypt(nonce, data, aad) if seal else AESGCM(key).decrypt(nonce, data, aad)


def _msg(mtype: int, body: bytes) -> bytes:
    return bytes([INTRO_VERSION, mtype]) + body


class IntroError(Exception):
    """A refused handshake step. The caller closes the connection and answers nothing."""


class BleIntro:
    """Both roles of the GATT introduction handshake. Session state is in memory only, bounded and
    short-lived; nonces, keys and payloads are never logged or written anywhere."""

    def __init__(self, clock=time.time):
        self._clock = clock
        self._lock = threading.Lock()
        self._sessions = {}
        self._seen = {}                    # nonce -> first seen (replay guard), bounded
        self._tokens = float(INTRO_RATE_BURST)
        self._refill_at = clock()
        self.counts = {"started": 0, "completed": 0, "refused": 0, "rate_limited": 0}

    # -- helpers --
    def _prune(self, now):
        for sid in [s for s, v in self._sessions.items() if now - v["t"] > INTRO_SESSION_TTL_S]:
            del self._sessions[sid]
        if len(self._seen) > INTRO_SEEN_MAX:
            for n in sorted(self._seen, key=self._seen.get)[:len(self._seen) - INTRO_SEEN_MAX]:
                del self._seen[n]

    def _fresh(self, nonce: bytes, now) -> bool:
        if nonce in self._seen:
            return False
        self._seen[nonce] = now
        return True

    def _take_token(self, now) -> bool:
        self._tokens = min(float(INTRO_RATE_BURST), self._tokens + (now - self._refill_at) * INTRO_RATE_PER_S)
        self._refill_at = now
        if self._tokens < 1.0:
            return False
        self._tokens -= 1.0
        return True

    def _refuse(self, sid, why):
        self._sessions.pop(sid, None)
        self.counts["refused"] += 1
        raise IntroError(why)

    @staticmethod
    def _parse(msg, mtype: int, n: int = None, at_least: int = None) -> bytes:
        msg = bytes(msg or b"")
        if len(msg) < 2 or msg[0] != INTRO_VERSION:
            raise IntroError("version")
        if msg[1] != mtype:
            raise IntroError("unexpected message")
        body = msg[2:]
        if (n is not None and len(body) != n) or (at_least is not None and len(body) < at_least):
            raise IntroError("length")
        return body

    def open_sessions(self) -> int:
        with self._lock:
            self._prune(self._clock())
            return len(self._sessions)

    # -- client: we resolved the peer's 0xFFA0 token, so we know which pairing key to prove --
    def client_start(self, peer_id: str, key: bytes, payload: bytes) -> tuple:
        if len(payload) > INTRO_MAX_PAYLOAD:
            raise IntroError("payload too large")
        now = self._clock()
        with self._lock:
            self._prune(now)
            if len(self._sessions) >= INTRO_MAX_SESSIONS:
                self.counts["rate_limited"] += 1
                raise IntroError("busy")
            nc = secrets.token_bytes(INTRO_NONCE_BYTES)
            self._seen[nc] = now
            sid = secrets.token_hex(12)
            self._sessions[sid] = {"role": "c", "stage": M_HELLO, "t": now, "nc": nc, "k": key,
                                   "peer": peer_id, "payload": payload}
            self.counts["started"] += 1
            return sid, _msg(M_HELLO, nc)

    def client_step(self, sid: str, msg: bytes) -> dict:
        now = self._clock()
        with self._lock:
            self._prune(now)
            s = self._sessions.get(sid)
            if not s or s["role"] != "c":
                raise IntroError("no such session")
            try:
                if s["stage"] == M_HELLO:
                    ns = self._parse(msg, M_CHALLENGE, n=INTRO_NONCE_BYTES)
                    if ns == s["nc"] or not self._fresh(ns, now):
                        self._refuse(sid, "replayed nonce")
                    s.update(stage=M_PROOF, ns=ns)
                    return {"reply": _msg(M_PROOF, _intro_proof(s["k"], b"client", s["nc"], ns)), "done": False}
                if s["stage"] == M_PROOF:
                    body = self._parse(msg, M_ACCEPT, at_least=INTRO_PROOF_BYTES + 16)
                    proof, ct = body[:INTRO_PROOF_BYTES], body[INTRO_PROOF_BYTES:]
                    if not hmac.compare_digest(proof, _intro_proof(s["k"], b"server", s["nc"], s["ns"])):
                        self._refuse(sid, "bad server proof")
                    ks = _session_key(s["k"], s["nc"], s["ns"])
                    try:
                        peer_payload = _aead(ks, 0x01, M_ACCEPT, ct, False)
                    except Exception:
                        self._refuse(sid, "bad ciphertext")
                    reply = _msg(M_FINISH, _aead(ks, 0x02, M_FINISH, s["payload"], True))
                    del self._sessions[sid]
                    self.counts["completed"] += 1
                    return {"reply": reply, "done": True, "peer": s["peer"], "payload": peer_payload}
            except IntroError as e:
                self._sessions.pop(sid, None)
                if str(e) not in ("replayed nonce", "bad server proof", "bad ciphertext"):
                    self.counts["refused"] += 1
                raise
            self._refuse(sid, "unexpected message")

    # -- server: anyone may connect; nothing but a random nonce goes out before the client's proof --
    def server_step(self, sid, msg: bytes, candidates, payload_for) -> dict:
        """candidates: [(peer_id, intro key)] of every pairing. payload_for(peer_id) -> our introduction
        bytes, built only once a proof has named the pairing."""
        now = self._clock()
        with self._lock:
            self._prune(now)
            if not sid:
                try:
                    nc = self._parse(msg, M_HELLO, n=INTRO_NONCE_BYTES)
                except IntroError:
                    self.counts["refused"] += 1
                    raise
                if not self._take_token(now) or len(self._sessions) >= INTRO_MAX_SESSIONS:
                    self.counts["rate_limited"] += 1
                    raise IntroError("rate limited")
                if not self._fresh(nc, now):
                    self.counts["refused"] += 1
                    raise IntroError("replayed nonce")
                ns = secrets.token_bytes(INTRO_NONCE_BYTES)
                self._seen[ns] = now
                sid = secrets.token_hex(12)
                self._sessions[sid] = {"role": "s", "stage": M_CHALLENGE, "t": now, "nc": nc, "ns": ns}
                self.counts["started"] += 1
                return {"sid": sid, "reply": _msg(M_CHALLENGE, ns), "done": False}
            s = self._sessions.get(sid)
            if not s or s["role"] != "s":
                self.counts["refused"] += 1
                raise IntroError("no such session")
            try:
                if s["stage"] == M_CHALLENGE:
                    proof = self._parse(msg, M_PROOF, n=INTRO_PROOF_BYTES)
                    match = None
                    for peer_id, k in candidates:
                        if hmac.compare_digest(proof, _intro_proof(k, b"client", s["nc"], s["ns"])):
                            match = (peer_id, k)
                            break
                    if not match:
                        raise IntroError("unpaired")
                    payload = payload_for(match[0])
                    if len(payload) > INTRO_MAX_PAYLOAD:
                        raise IntroError("payload too large")
                    ks = _session_key(match[1], s["nc"], s["ns"])
                    s.update(stage=M_ACCEPT, peer=match[0], ks=ks)
                    return {"sid": sid, "done": False,
                            "reply": _msg(M_ACCEPT, _intro_proof(match[1], b"server", s["nc"], s["ns"]) +
                                          _aead(ks, 0x01, M_ACCEPT, payload, True))}
                if s["stage"] == M_ACCEPT:
                    ct = self._parse(msg, M_FINISH, at_least=16)
                    try:
                        peer_payload = _aead(s["ks"], 0x02, M_FINISH, ct, False)
                    except Exception:
                        raise IntroError("bad ciphertext")
                    del self._sessions[sid]
                    self.counts["completed"] += 1
                    return {"sid": sid, "reply": b"", "done": True, "peer": s["peer"], "payload": peer_payload}
                raise IntroError("unexpected message")
            except IntroError:
                self._sessions.pop(sid, None)
                self.counts["refused"] += 1
                raise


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

    @staticmethod
    def record_id(node_id: str) -> str:
        """16-hex id for a met record, the same shape as an encounter record id (never the node key)."""
        return hashlib.sha256(b"omni-ble-met-id\n" + str(node_id).lower().encode("ascii")).hexdigest()[:16]

    def view(self) -> list:
        """Every met record, freshest first: [{id, node_id, name, first_met, last_met}] (seconds)."""
        with self._lock:
            items = sorted(self._met.values(), key=lambda r: -r.get("last_met", 0))
            return [{"id": self.record_id(r["node_id"]), "node_id": r["node_id"], "name": r.get("name") or "",
                     "first_met": r.get("first_met", 0), "last_met": r.get("last_met", 0)} for r in items]

    def forget(self, rid: str = None) -> int:
        """Forget one record by its record_id, or every record (rid None). Returns how many went."""
        with self._lock:
            if rid is None:
                n = len(self._met)
                self._met.clear()
            else:
                gone = [k for k in self._met if self.record_id(k) == rid]
                for k in gone:
                    del self._met[k]
                n = len(gone)
            if n:
                self._save_locked()
            return n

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
