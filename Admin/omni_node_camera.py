"""Pair by camera on the desktop (Omni Node 0.6.1): read a pairing QR from the computer's camera.

Hard rules (George's desktop camera QR spec, Nov 29 2026):
- The camera opens only when Scan a code is clicked, and only while the scan runs. Nothing here runs at
  start, in the background or when idle.
- Frames live in memory only, one at a time, and are dropped. Nothing is recorded, stored, sent or counted.
- The QR carries the secret mesh key: this module never prints, logs or returns anything but the scanned
  text to its caller, and the caller passes it straight to the core's pair_accept.
- Only text that starts with omni://pair?p= (and that the core can parse) counts as a pairing code.
- It ends the moment a code is read, the person cancels, SCAN_TIMEOUT_S passes, the app loses focus
  (the caller calls stop()) or the camera stops giving frames (permission revoked, unplugged). The
  device is released before the caller hears the outcome, and there is no retry loop.
- 0.6.5: a stalled camera can't defeat the timeout or Cancel. The blocking read runs on a reader thread and
  the worker checks Cancel and the deadline every POLL_S while it waits (see CameraScan._run).

Library: OpenCV (`opencv-python-headless`, Apache-2.0, offline; VideoCapture + the built-in
QRCodeDetector). It opens the local camera device and decodes in-process; it has no network code path
that this module uses. Optional: when it is missing, available() is False and the shell hides the button.
"""
import base64
import importlib.util
import os
import queue
import threading
import time

import omni_node_core as C

SCAN_TIMEOUT_S = 60
# 0.6.5: how often the worker looks at Cancel and the deadline while a frame read is outstanding.
POLL_S = 0.05
PAIR_PREFIX = "omni://pair?p="
PREVIEW_MAX_W = 480

# Outcomes handed to on_done(outcome, text). text is only set for READ.
READ, NOT_OMNI, NO_CAMERA, LOST, TIMEOUT, CANCELLED = "read", "not_omni", "no_camera", "lost", "timeout", "cancelled"


def available() -> bool:
    """True when OpenCV is installed. Checks without importing it (no camera, no cost at start)."""
    try:
        return importlib.util.find_spec("cv2") is not None
    except (ImportError, ValueError):
        return False


def is_pair_text(text) -> bool:
    """Only an Omni pairing text may reach pair_accept."""
    if not isinstance(text, str) or not text.startswith(PAIR_PREFIX) or len(text) <= len(PAIR_PREFIX) \
            or any(ch.isspace() for ch in text) or len(text) > 4096:
        return False
    try:
        return C.parse_pair_input(text) is not None
    except Exception:
        return False


def open_default_camera():
    """The first local camera, or None when there is none or the OS denies it (Windows camera privacy)."""
    import cv2
    if os.name == "nt":
        backend = cv2.CAP_DSHOW
    elif hasattr(cv2, "CAP_V4L2") and os.path.exists("/dev/video0"):
        backend = cv2.CAP_V4L2
    else:
        backend = cv2.CAP_ANY
    cap = cv2.VideoCapture(0, backend)
    if not cap.isOpened():
        cap.release()
        return None
    return cap


def default_decoder():
    import cv2
    det = cv2.QRCodeDetector()

    def decode(frame) -> str:
        try:
            text, _pts, _ = det.detectAndDecode(frame)
        except Exception:
            return ""
        return text or ""
    return decode


def preview_png_b64(frame, max_w: int = PREVIEW_MAX_W) -> str:
    """One frame as a base64 PNG for a Tk PhotoImage. Kept in memory only."""
    import cv2
    h, w = frame.shape[:2]
    if w > max_w:
        frame = cv2.resize(frame, (max_w, int(h * max_w / w)))
    ok, buf = cv2.imencode(".png", frame)
    return base64.b64encode(buf.tobytes()).decode("ascii") if ok else ""


class CameraScan:
    """One scan: a worker thread owns the camera from start() until it reports an outcome.

    on_frame(frame) and on_done(outcome, text) are called from the worker thread; a Tk caller hands them
    over to its own thread. open_camera/decode/clock are injectable for tests.
    """

    def __init__(self, open_camera=None, decode=None, timeout_s: float = SCAN_TIMEOUT_S, clock=time.monotonic):
        self._open = open_camera or open_default_camera
        self._decode = decode
        self.timeout_s = timeout_s
        self._clock = clock
        self._stop = threading.Event()
        self._thread = None
        self.camera_open = False

    def start(self, on_frame, on_done):
        if self._thread is not None:
            return
        self._thread = threading.Thread(target=self._run, args=(on_frame, on_done), daemon=True)
        self._thread.start()

    def stop(self):
        """Cancel, lose focus, close the window: the worker releases the camera and reports CANCELLED."""
        self._stop.set()

    def join(self, timeout=None):
        if self._thread is not None:
            self._thread.join(timeout)

    def _run(self, on_frame, on_done):
        outcome, text, cap = CANCELLED, None, None
        reader = None
        try:
            if self._stop.is_set():
                return
            cap = self._open()
            if cap is None:
                outcome = NO_CAMERA
                return
            self.camera_open = True
            decode = self._decode or default_decoder()
            reader = _FrameReader(cap)
            t0 = self._clock()
            while True:
                if self._stop.is_set():
                    outcome = CANCELLED
                    return
                if self._clock() - t0 > self.timeout_s:
                    outcome = TIMEOUT
                    return
                # 0.6.5: cap.read() can block forever on a stalled camera, so it runs on a reader thread
                # and this worker waits for it in POLL_S slices, checking Cancel and the deadline between
                # them. When the scan ends with a read still blocked, the release in finally (this
                # thread) unblocks it on the usual backends; a late frame is dropped by the reader.
                got = reader.next_frame(lambda: self._stop.is_set()
                                        or self._clock() - t0 > self.timeout_s)
                if got is None:
                    continue            # Cancel or deadline while waiting: the checks above report it
                ok, frame = got
                if not ok or frame is None:
                    outcome = LOST          # revoked or unplugged mid-scan: stop, no retry
                    return
                found = decode(frame)
                if found:
                    if is_pair_text(found):
                        outcome, text = READ, found
                    else:
                        outcome = NOT_OMNI
                    return
                on_frame(frame)
                frame = None
        except Exception:
            outcome = LOST if self.camera_open else NO_CAMERA
        finally:
            if reader is not None:
                reader.close()
            if cap is not None:
                try:
                    cap.release()
                except Exception:
                    pass
            self.camera_open = False
            on_done(outcome, text)


class _FrameReader:
    """Reads one frame at a time on its own thread, only when asked (never ahead), so a blocked
    cap.read() can't hold the scan worker. Frames stay in memory and are dropped after use."""

    def __init__(self, cap):
        self._cap = cap
        self._want = threading.Event()
        self._closed = threading.Event()
        self._out = queue.Queue(maxsize=1)
        self._pending = False
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _loop(self):
        while True:
            self._want.wait()
            self._want.clear()
            if self._closed.is_set():
                return
            try:
                got = self._cap.read()
            except Exception:
                got = (False, None)
            if self._closed.is_set():
                return                  # the scan ended while this read was blocked: drop the frame
            self._out.put(got)

    def next_frame(self, should_stop):
        """(ok, frame) from the camera, or None if should_stop() turned true while waiting."""
        if not self._pending:
            self._pending = True
            self._want.set()
        while True:
            try:
                got = self._out.get(timeout=POLL_S)
            except queue.Empty:
                if should_stop():
                    return None
                continue
            self._pending = False
            return got

    def close(self):
        self._closed.set()
        self._want.set()
