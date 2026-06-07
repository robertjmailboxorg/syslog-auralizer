#!/usr/bin/env python3
"""
syslog-auralizer — tail syslog, map events to sounds, stream PCM to stdout
HARDENED VERSION - May 2026
"""

import argparse
import logging
import math
import os
import re
import stat as _stat
import sys
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from pathlib import Path
from typing import Optional

import yaml

try:
    from pydub import AudioSegment
except ImportError:
    sys.exit("pydub not found: pip install pydub")

# ---------------------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    stream=sys.stderr,
)
log = logging.getLogger("auralizer")

# ---------------------------------------------------------------------------
# SECURITY: Sanitization helper
# ---------------------------------------------------------------------------
def sanitize_text(text: str) -> str:
    """
    Strips ANSI escape sequences and non-printable characters to prevent 
    terminal injection and log spoofing.
    """
    # Remove ANSI escape sequences (e.g., colors, terminal titles)
    ansi_escape = re.compile(r'\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])')
    text = ansi_escape.sub('', text)
    # Filter to only printable characters
    return "".join(c for c in text if c.isprintable())

# ---------------------------------------------------------------------------
# SECURITY: Safe regex compilation with ReDoS timeout protection
# ---------------------------------------------------------------------------
_re_executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="re_compile")

def safe_compile(pattern: str, flags=0, timeout: float = 2.0) -> re.Pattern:
    """
    Compiles a regex pattern with a hard timeout to prevent ReDoS from
    pathological patterns supplied via the config file.
    Raises ValueError on timeout or compilation error.
    """
    future = _re_executor.submit(re.compile, pattern, flags)
    try:
        return future.result(timeout=timeout)
    except FuturesTimeoutError:
        future.cancel()
        raise ValueError(
            f"Regex pattern timed out after {timeout}s (possible ReDoS): {pattern!r}"
        )
    except re.error as e:
        raise ValueError(f"Invalid regex pattern {pattern!r}: {e}") from e


# ---------------------------------------------------------------------------
# SECURITY: Config schema validation
# ---------------------------------------------------------------------------
def validate_config(cfg: dict):
    """Minimal structural validation to catch bad config early."""
    if not isinstance(cfg, dict):
        raise ValueError("Config root must be a YAML mapping")

    for key in ("ambient", "escalation"):
        val = cfg.get(key)
        if val is not None and not isinstance(val, dict):
            raise ValueError(f"Config key '{key}' must be a mapping, got {type(val).__name__}")

    ambient = cfg.get("ambient", {})
    for num_key in ("volume_db", "duck_db", "event_target_db", "event_max_boost_db"):
        v = ambient.get(num_key)
        if v is not None and not isinstance(v, (int, float)):
            raise ValueError(f"ambient.{num_key} must be a number, got {type(v).__name__}: {v!r}")

    esc = cfg.get("escalation", {})
    for num_key in ("window_seconds", "uneasy_at", "alarm_at"):
        v = esc.get(num_key)
        if v is not None:
            if not isinstance(v, (int, float)):
                raise ValueError(f"escalation.{num_key} must be a number, got {type(v).__name__}: {v!r}")
            if v <= 0:
                raise ValueError(f"escalation.{num_key} must be > 0, got {v!r}")

    rules = cfg.get("rules", [])
    if not isinstance(rules, list):
        raise ValueError("Config key 'rules' must be a list")
    for i, rule in enumerate(rules):
        if not isinstance(rule, dict):
            raise ValueError(f"Rule #{i} must be a mapping")
        m = rule.get("match", {})
        for re_key in ("message", "tag", "host"):
            v = m.get(re_key)
            if v is not None and not isinstance(v, str):
                raise ValueError(f"Rule #{i} match.{re_key} must be a string, got {type(v).__name__}: {v!r}")
        vol = rule.get("volume")
        if vol is not None:
            if not isinstance(vol, (int, float)):
                raise ValueError(f"Rule #{i} volume must be a number, got {type(vol).__name__}: {vol!r}")
            if not (0.0 <= float(vol) <= 10.0):
                raise ValueError(f"Rule #{i} volume must be in [0.0, 10.0], got {vol!r}")
        cd = rule.get("cooldown")
        if cd is not None and not isinstance(cd, (int, float)):
            raise ValueError(f"Rule #{i} cooldown must be a number, got {type(cd).__name__}: {cd!r}")


# ---------------------------------------------------------------------------
SEVERITY_ALIASES = {
    "0": "emergency", "1": "alert", "2": "critical", "3": "error",
    "4": "warning",   "5": "notice", "6": "informational", "7": "debug",
    "emerg": "emergency", "emergency": "emergency",
    "alert": "alert",
    "crit": "critical",   "critical": "critical",
    "err":  "error",      "error": "error",
    "warn": "warning",    "warning": "warning",
    "notice": "notice",
    "info": "informational", "informational": "informational",
    "debug": "debug",
}

SEVERITY_LEVEL = {
    "emergency": 0, "alert": 1, "critical": 2, "error": 3,
    "warning": 4,   "notice": 5, "informational": 6, "debug": 7,
}

# ---------------------------------------------------------------------------
_RE_3164 = re.compile(
    r'^<(?P<pri>\d+)>(?P<timestamp>\w{3}\s+\d+\s+[\d:]+)\s+'
    r'(?P<host>\S+)\s+(?P<tag>\S+?)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$'
)
_RE_5424 = re.compile(
    r'^<(?P<pri>\d+)>\d+\s+(?P<timestamp>\S+)\s+(?P<host>\S+)\s+'
    r'(?P<app>\S+)\s+(?P<pid>\S+)\s+(?P<msgid>\S+)\s+(?P<sd>\S+|\[.*?\])\s*(?P<msg>.*)$'
)
_RE_PLAIN = re.compile(
    r'^(?:(?P<timestamp>\w{3}\s+\d+\s+[\d:]+|\d{4}-\d\d-\d\dT[\d:.]+Z?)\s+)?'
    r'(?P<host>\S+)\s+(?P<tag>\S+?)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$'
)

_SEVERITY_KEYWORDS = {
    "emergency": ["panic", "emergency"],
    "alert":     ["alert"],
    "critical":  ["critical", "fatal"],
    "error":     ["error", "fail", "failed", "failure", "denied", "refused",
                  "unable", "cannot", "can't", "segfault", "killed", "oom"],
    "warning":   ["warning", "warn", "deprecated", "slow", "timeout",
                  "unreachable", "down", "disconnect"],
    "notice":    ["notice", "started", "stopped", "restarted", "reloaded"],
    "informational": ["info", "accepted", "connected", "opened"],
    "debug":     ["debug"],
}


def pri_to_severity(pri: int) -> str:
    return list(SEVERITY_LEVEL.keys())[pri & 0x07]


def guess_severity(line: str) -> str:
    low = line.lower()
    for sev, keywords in _SEVERITY_KEYWORDS.items():
        for kw in keywords:
            if kw in low:
                return sev
    return "informational"


def parse_syslog_line(line: str) -> dict:
    # SECURITY: Work on sanitized input limited in length
    result = {"severity": "informational", "host": "", "tag": "", "msg": line, "raw": line}
    m = _RE_3164.match(line) or _RE_5424.match(line)
    if m:
        d = m.groupdict()
        result["severity"] = pri_to_severity(int(d["pri"]))
        result["host"] = d.get("host", "")
        result["tag"]  = d.get("tag") or d.get("app") or ""
        result["msg"]  = d.get("msg", "")
        return result
    m = _RE_PLAIN.match(line)
    if m:
        d = m.groupdict()
        result["host"] = d.get("host", "")
        result["tag"]  = d.get("tag", "")
        result["msg"]  = d.get("msg", line)
        result["severity"] = guess_severity(line)
        return result
    result["severity"] = guess_severity(line)
    result["msg"] = line
    return result


# ---------------------------------------------------------------------------

def normalize_severities(lst) -> list:
    if lst is None:
        return list(SEVERITY_LEVEL.keys())
    out = []
    for s in lst:
        n = SEVERITY_ALIASES.get(str(s).lower())
        if n:
            out.append(n)
        else:
            log.warning("Unknown severity '%s' in config, ignoring", s)
    return out


def load_config(path: str) -> dict:
    with open(path) as f:
        cfg = yaml.safe_load(f)
    # SECURITY: Validate structure and types before processing
    validate_config(cfg)
    for i, rule in enumerate(cfg.get("rules", [])):
        m = rule.get("match", {})
        m["_severities"] = normalize_severities(m.get("severity"))
        for re_key, flag_name in (("message", "_message_re"), ("tag", "_tag_re"), ("host", "_host_re")):
            if re_key in m:
                try:
                    # SECURITY: safe_compile enforces a timeout against ReDoS
                    m[flag_name] = safe_compile(m[re_key], re.IGNORECASE)
                except ValueError as e:
                    raise ValueError(f"Rule #{i}: {e}") from e

        raw_excludes = m.get("exclude")
        if raw_excludes is not None:
            if isinstance(raw_excludes, str):
                raw_excludes = [raw_excludes]
            m["_exclude_res"] = [re.compile(re.escape(e), re.IGNORECASE) for e in raw_excludes]
    return cfg


# ---------------------------------------------------------------------------

class SampleCache:
    MAX_ENTRIES = 64  # DoS guard: prevents unbounded memory growth

    def __init__(self, base_dir: str):
        self.base_dir = Path(base_dir).resolve()
        self._cache: dict[str, AudioSegment] = {}
        self._access_order: deque[str] = deque()  # LRU tracking
        log.info("SampleCache base dir: %s (max %d entries)", self.base_dir, self.MAX_ENTRIES)

    def resolve(self, path: str) -> Path:
        p = Path(path)
        if p.is_absolute():
            return p
        
        # Strip leading "sounds" component if base_dir is already named "sounds"
        parts = p.parts
        if len(parts) > 1 and parts[0].lower() == "sounds" and self.base_dir.name.lower() == "sounds":
            p = Path(*parts[1:])
            
        # SECURITY: Prevent path traversal by resolving and checking containment.
        # NOTE: str.startswith() is unsafe — "/tmp/sounds-evil" starts with "/tmp/sounds".
        # Use Path.is_relative_to() (Python 3.9+) for a proper prefix check.
        resolved = (self.base_dir / p).resolve()
        try:
            resolved.relative_to(self.base_dir)
        except ValueError:
            log.warning("Security: Blocked path traversal attempt in config: %s", path)
            return Path("/dev/null")
        return resolved

    def get(self, path: str) -> Optional[AudioSegment]:
        if path in self._cache:
            # LRU: move to most-recently-used position
            self._access_order.remove(path)
            self._access_order.append(path)
            return self._cache[path]
        full = self.resolve(path)
        if not full.exists():
            # SECURITY: Use repr to avoid escape codes if 'path' came from malicious input
            log.warning("Sound file not found: %r (base: %s)", path, self.base_dir)
            return None
        # DoS guard: weiger bestanden groter dan 50 MB op disk.
        # Een gecomprimeerd audiobestand dat groter is dan dit is al uitzonderlijk;
        # een "decompressiebom" van enkele KB valt hier niet onder maar wordt
        # alsnog afgevangen door de MemoryError-handler hieronder.
        MAX_FILE_BYTES = 50 * 1024 * 1024  # 50 MB
        try:
            file_size = full.stat().st_size
        except OSError as e:
            log.error("Cannot stat %s: %s", full, e)
            return None
        if file_size > MAX_FILE_BYTES:
            log.warning(
                "Refused to load %s: bestand te groot (%d MB > %d MB limiet)",
                full, file_size // (1024 * 1024), MAX_FILE_BYTES // (1024 * 1024),
            )
            return None

        try:
            seg = AudioSegment.from_file(str(full))
            seg = seg.set_frame_rate(44100).set_channels(2).set_sample_width(2)
            # LRU eviction when cache is full
            if len(self._cache) >= self.MAX_ENTRIES:
                evict = self._access_order.popleft()
                del self._cache[evict]
                log.debug("SampleCache evicted: %s", evict)
            self._cache[path] = seg
            self._access_order.append(path)
            log.info("Loaded: %s (%.1fs)", full, len(seg) / 1000)
            return seg
        except MemoryError:
            # Decompressiebom: bestand paste op disk maar explodeerde in RAM
            log.error(
                "MemoryError bij laden van %s — mogelijk gecomprimeerde bom; bestand geskipt",
                full,
            )
            return None
        except Exception as e:
            log.error("Failed to load %s: %s", full, e)
            return None


# ---------------------------------------------------------------------------

CHUNK_DURATION_MS = 100
SAMPLE_RATE       = 44100
CHANNELS          = 2
SAMPLE_WIDTH      = 2
BYTES_PER_MS      = SAMPLE_RATE * CHANNELS * SAMPLE_WIDTH // 1000  # 176


def vol_to_db(volume: float) -> float:
    if volume <= 0:
        return -60.0
    if volume >= 1.0:
        return 0.0
    return 20.0 * math.log10(volume)


class EventSlot:
    def __init__(self, seg: AudioSegment, volume_db: float):
        self.seg = seg
        self.pos = 0
        self.volume_db = volume_db

    def read_chunk(self, ms: int) -> Optional[AudioSegment]:
        seg_len = len(self.seg)
        if self.pos >= seg_len:
            return None
        start = self.pos
        end   = start + ms
        if end <= seg_len:
            chunk = self.seg[start:end]
        else:
            chunk = self.seg[start:] + AudioSegment.silent(
                duration=end - seg_len, frame_rate=SAMPLE_RATE
            ).set_channels(2).set_sample_width(2)
        self.pos = min(end, seg_len)
        return chunk

    def is_done(self) -> bool:
        return self.pos >= len(self.seg)


class Mixer:
    MAX_EVENTS = 9

    def __init__(self, cfg: dict, cache: SampleCache, output=None):
        self.cfg   = cfg
        self.cache = cache
        self.out   = output or sys.stdout.buffer

        ambient_cfg = cfg.get("ambient", {})
        self.ambient_tracks = {
            "calm":   ambient_cfg.get("calm",   ambient_cfg.get("default")),
            "uneasy": ambient_cfg.get("uneasy", ambient_cfg.get("default")),
            "alarm":  ambient_cfg.get("alarm",  ambient_cfg.get("default")),
        }
        self.default_ambient = ambient_cfg.get("default") or next(
            (v for v in self.ambient_tracks.values() if v), None
        )
        self.ambient_volume_db = float(ambient_cfg.get("volume_db", -6))
        self.duck_db           = float(ambient_cfg.get("duck_db", -2))
        self.event_target_db   = float(ambient_cfg.get("event_target_db", -14))
        self.event_max_boost_db = float(ambient_cfg.get("event_max_boost_db", 6))

        esc = cfg.get("escalation", {})
        self.esc_window    = esc.get("window_seconds", 60)
        self.esc_uneasy_at = esc.get("uneasy_at", 5)
        self.esc_alarm_at  = esc.get("alarm_at", 15)

        self._event_times: deque = deque()
        self._active_events: list[EventSlot] = []
        self._pending: list[tuple] = []
        self._pending_max = self.MAX_EVENTS * 4  # DoS guard: cap queued-but-unplayed events
        self._queue_lock = threading.Lock()

        self._ambient_state = "calm"
        self._ambient_seg: Optional[AudioSegment] = None
        self._ambient_pos = 0
        self._running = False

    def trigger(self, sound_path: str, volume: float = 1.0):
        seg = self.cache.get(sound_path)
        if seg is None:
            return
        # Fix #12: volume=0 means "don't play" — skip rather than queuing at -60 dB
        if volume <= 0:
            log.debug("Skipped (volume=0): %s", sound_path)
            return
        current_db = seg.dBFS
        if current_db > -100:
            normalize_gain = self.event_target_db - current_db
            normalize_gain = min(normalize_gain, self.event_max_boost_db)
        else:
            normalize_gain = 0
        extra_db = vol_to_db(volume)
        total_db = normalize_gain + extra_db
        log.debug("Queued: %s (total=%.1f dB)", sound_path, total_db)
        with self._queue_lock:
            if len(self._pending) >= self._pending_max:
                log.warning("Pending queue full (%d), dropping event: %s", self._pending_max, sound_path)
                return
            self._pending.append((seg, total_db))
            self._event_times.append(time.monotonic())

    def run(self):
        self._running = True
        try:
            self._loop()
        except BrokenPipeError:
            pass
        finally:
            self._running = False

    def _current_ambient_state(self) -> str:
        now = time.monotonic()
        # SECURITY: _event_times is also written by trigger() under _queue_lock.
        # We must hold the same lock here to avoid a TOCTOU race between
        # len() and popleft() across threads (deque is not atomically iterable).
        with self._queue_lock:
            while self._event_times and now - self._event_times[0] > self.esc_window:
                self._event_times.popleft()
            count = len(self._event_times)
        if count >= self.esc_alarm_at:
            return "alarm"
        if count >= self.esc_uneasy_at:
            return "uneasy"
        return "calm"

    def _load_ambient(self, state: str) -> Optional[AudioSegment]:
        path = (self.ambient_tracks.get(state)
                or self.ambient_tracks.get("calm")
                or self.default_ambient)
        if path is None:
            return None
        return self.cache.get(path)

    def _loop(self):
        chunk_bytes = CHUNK_DURATION_MS * BYTES_PER_MS
        silence = (
            AudioSegment.silent(duration=CHUNK_DURATION_MS, frame_rate=SAMPLE_RATE)
            .set_channels(2).set_sample_width(2)
        )

        self._ambient_seg = self._load_ambient("calm")
        if self._ambient_seg is None:
            log.warning("No ambient sound loaded — outputting silence")

        loop_start = time.monotonic()
        chunk_index = 0

        while True:
            new_state = self._current_ambient_state()
            if new_state != self._ambient_state:
                log.info("Ambient state: %s → %s", self._ambient_state, new_state)
                self._ambient_state = new_state
                new_seg = self._load_ambient(new_state)
                if new_seg is not None:
                    self._ambient_seg = new_seg
                    self._ambient_pos = 0

            chunk = silence
            if self._ambient_seg is not None:
                seg_len = len(self._ambient_seg)
                if seg_len > 0:
                    start = self._ambient_pos % seg_len
                    end   = start + CHUNK_DURATION_MS
                    if end <= seg_len:
                        chunk = self._ambient_seg[start:end]
                    else:
                        chunk = (self._ambient_seg[start:]
                                 + self._ambient_seg[:end - seg_len])
                        chunk = chunk[:CHUNK_DURATION_MS]
                    self._ambient_pos = (self._ambient_pos + CHUNK_DURATION_MS) % seg_len

            with self._queue_lock:
                for seg, db in self._pending:
                    if len(self._active_events) < self.MAX_EVENTS:
                        self._active_events.append(EventSlot(seg, db))
                self._pending.clear()

            duck = self.duck_db if self._active_events else 0
            chunk = chunk + (self.ambient_volume_db + duck)

            still_active = []
            for slot in self._active_events:
                ev_chunk = slot.read_chunk(CHUNK_DURATION_MS)
                if ev_chunk is not None:
                    if slot.volume_db != 0:
                        ev_chunk = ev_chunk + slot.volume_db
                    chunk = chunk.overlay(ev_chunk, gain_during_overlay=0)
                if not slot.is_done():
                    still_active.append(slot)
            self._active_events = still_active

            raw = chunk.raw_data
            if len(raw) < chunk_bytes:
                raw = raw + b'\x00' * (chunk_bytes - len(raw))
            self.out.write(raw[:chunk_bytes])
            self.out.flush()

            chunk_index += 1
            next_chunk_at = loop_start + chunk_index * (CHUNK_DURATION_MS / 1000.0)
            remaining = next_chunk_at - time.monotonic()
            if remaining > 0:
                time.sleep(remaining)
            elif remaining < -0.15:
                log.warning("Mixer fell %.0f ms behind, resetting clock", -remaining * 1000)
                new_start = time.monotonic()
                # Verfijnde purge: gooi alleen entries weg die ouder zijn dan
                # het escalation-window t.o.v. de nieuwe loop_start.
                # Zo blijft recente geschiedenis bewaard en springt de ambient-
                # state niet onterecht terug naar "calm" tijdens een log-flood.
                cutoff = new_start - self.esc_window
                with self._queue_lock:
                    while self._event_times and self._event_times[0] < cutoff:
                        self._event_times.popleft()
                loop_start = new_start
                chunk_index = 1


# ---------------------------------------------------------------------------

class RuleEngine:
    def __init__(self, cfg: dict, mixer: Mixer):
        self.rules = cfg.get("rules", [])
        self.mixer = mixer
        self._cooldowns: dict[str, float] = {}

    def process(self, parsed: dict):
        sev  = parsed["severity"]
        # SECURITY: ReDoS protection - truncate message for regex operations
        msg  = parsed["msg"][:1024]
        tag  = parsed["tag"]
        host = parsed["host"]

        for rule in self.rules:
            m = rule.get("match", {})

            if sev not in m.get("_severities", list(SEVERITY_LEVEL.keys())):
                continue

            sev_level = SEVERITY_LEVEL.get(sev, 6)
            if "min_severity_level" in m and sev_level > m["min_severity_level"]:
                continue
            if "max_severity_level" in m and sev_level < m["max_severity_level"]:
                continue

            if "_message_re" in m and not m["_message_re"].search(msg):
                continue
            if "_tag_re" in m and not m["_tag_re"].search(tag):
                continue
            if "_host_re" in m and not m["_host_re"].search(host):
                continue
            if any(exc_re.search(msg) for exc_re in m.get("_exclude_res", [])):
                continue

            rule_name = rule.get("name", rule.get("sound", ""))
            cooldown  = rule.get("cooldown", 0)
            now       = time.monotonic()
            last      = self._cooldowns.get(rule_name, 0)
            if cooldown > 0 and now - last < cooldown:
                continue

            self._cooldowns[rule_name] = now
            sound  = rule.get("sound")
            volume = rule.get("volume", 1.0)

            # SECURITY: Always log sanitized output
            log.info("Rule '%s' matched: sev=%s tag=%s msg=%r",
                     rule_name, sev, tag, msg[:60])
            if sound:
                self.mixer.trigger(sound, volume)

            if not rule.get("continue", False):
                break


# ---------------------------------------------------------------------------

def tail_file(path: str, engine: RuleEngine, reopen_interval: float = 5.0):
    log.info("Tailing: %s", path)
    f = None
    inode = None
    last_pos = 0  # bijhouden waar we waren voor truncatie-detectie

    # Rate-limit: zelfde token-bucket als tail_stdin zodat een exploderende
    # logfile de Rule Engine (regex-matching) niet volledig kan claimen.
    _RATE_LIMIT   = 10_000   # regels per seconde
    _BUCKET_SIZE  = 500      # burst-allowance
    _tokens       = float(_BUCKET_SIZE)
    _last_refill  = time.monotonic()

    try:
        while True:
            try:
                st = os.stat(path)
                cur_inode = st.st_ino
                cur_size  = st.st_size

                reopen = False
                if f is None:
                    reopen = True
                elif cur_inode != inode:
                    # Normale rotatie: rename + nieuwe file aangemaakt
                    log.info("Inode gewijzigd voor %s (%d → %d), heropenen",
                             path, inode, cur_inode)
                    reopen = True
                elif cur_size < last_pos:
                    # copytruncate (of handmatige truncatie): zelfde inode maar
                    # bestand is kleiner dan onze leespositie — spring terug naar begin.
                    log.info("Truncatie gedetecteerd voor %s (pos %d > size %d), heropenen",
                             path, last_pos, cur_size)
                    reopen = True

                if reopen:
                    if f:
                        f.close()
                    # SECURITY: lstat-check — weiger symlinks en FIFOs
                    lst = os.lstat(path)
                    if not _stat.S_ISREG(lst.st_mode):
                        log.warning(
                            "Security: %s is geen regulier bestand (mode %o) — overgeslagen",
                            path, lst.st_mode,
                        )
                        time.sleep(reopen_interval)
                        continue
                    f = open(path, "r", errors="replace")
                    inode = cur_inode
                    f.seek(0, 2)          # spring naar huidig einde
                    last_pos = f.tell()
                    log.info("Opened %s (inode %d, pos %d)", path, inode, last_pos)

                # Token-bucket refill
                now = time.monotonic()
                _tokens = min(_BUCKET_SIZE, _tokens + (now - _last_refill) * _RATE_LIMIT)
                _last_refill = now

                # SECURITY: Limit read size per line
                line = f.readline(2048)
                if line:
                    # Partial-line guard: als readline precies 2048 tekens teruggaf
                    # zonder newline, zijn we midden in een regel gestopt.
                    # Lees de rest weg zodat de volgende iteratie een schone regel krijgt.
                    if len(line) == 2048 and not line.endswith('\n'):
                        log.warning("Regel langer dan 2048 tekens in %s — rest weggegooid", path)
                        # Lees door totdat we een newline of EOF bereiken
                        while True:
                            tail = f.readline(2048)
                            if not tail or tail.endswith('\n'):
                                break
                        last_pos = f.tell()
                        # Gooi de te-lange regel weg; ga naar volgende iteratie
                        continue

                    last_pos = f.tell()
                    line = line.rstrip('\n')

                    # Rate-limit
                    if _tokens < 1.0:
                        log.warning("tail_file rate limit overschreden, regel gedropt: %s", path)
                        continue
                    _tokens -= 1.0

                    # SECURITY: Sanitize and truncate for parsing
                    line = sanitize_text(line)
                    parsed = parse_syslog_line(line[:1024])
                    engine.process(parsed)
                else:
                    time.sleep(0.05)
            except FileNotFoundError:
                log.warning("Log file not found: %s — waiting...", path)
                if f:
                    f.close()
                    f = None
                inode = None
                last_pos = 0
                time.sleep(reopen_interval)
            except Exception as e:
                log.error("tailer error: %s", e)
                time.sleep(1)
    finally:
        # Garanteer dat de file handle altijd gesloten wordt (ook bij KeyboardInterrupt)
        if f:
            f.close()


def tail_stdin(engine: RuleEngine):
    log.info("Reading syslog lines from stdin")
    # Fix #14: Rate-limit stdin processing to prevent a fast pipe from
    # saturating the rule engine. 10 000 lines/s is generous for syslog.
    _STDIN_RATE_LIMIT = 10_000          # lines per second
    _STDIN_BUCKET_SIZE = 500            # burst allowance
    _tokens = float(_STDIN_BUCKET_SIZE)
    _last_refill = time.monotonic()

    for line in sys.stdin:
        # Token-bucket: refill since last line
        now = time.monotonic()
        elapsed = now - _last_refill
        _last_refill = now
        _tokens = min(_STDIN_BUCKET_SIZE, _tokens + elapsed * _STDIN_RATE_LIMIT)

        if _tokens < 1.0:
            log.warning("stdin rate limit exceeded, dropping line")
            continue
        _tokens -= 1.0

        # SECURITY: Limit processing length
        line = line[:2048].rstrip('\n')
        if line:
            line = sanitize_text(line)
            parsed = parse_syslog_line(line[:1024])
            engine.process(parsed)


# ---------------------------------------------------------------------------

def parse_log_arg(arg: str) -> tuple:
    if ':' in arg:
        idx = arg.rfind(':')
        maybe_log    = arg[:idx]
        maybe_config = arg[idx + 1:]
        if maybe_config:
            return maybe_log, maybe_config
    return arg, None


def main():
    parser = argparse.ArgumentParser(
        description="syslog → ambient sound → Icecast (Hardened Version)",
    )
    parser.add_argument("--config", "-c", default="config/rules.yaml")
    parser.add_argument("--log", "-l", action="append", default=None)
    parser.add_argument("--sounds-dir", default="sounds")
    parser.add_argument("--debug", action="store_true")
    args = parser.parse_args()

    if args.debug:
        logging.getLogger().setLevel(logging.DEBUG)

    global_cfg = load_config(args.config)
    cache      = SampleCache(args.sounds_dir)
    mixer      = Mixer(global_cfg, cache)

    threading.Thread(target=mixer.run, daemon=True).start()

    if args.log:
        _cfg_cache: dict = {args.config: global_cfg}
        _cfg_cache_lock = threading.Lock()

        def get_engine(config_path):
            path = config_path or args.config
            with _cfg_cache_lock:
                if path not in _cfg_cache:
                    _cfg_cache[path] = load_config(path)
                return RuleEngine(_cfg_cache[path], mixer)

        log_pairs = [parse_log_arg(a) for a in args.log]

        if len(log_pairs) == 1:
            logpath, cfg_path = log_pairs[0]
            engine = get_engine(cfg_path)
            tail_file(logpath, engine)
        else:
            threads = []
            for logpath, cfg_path in log_pairs:
                engine = get_engine(cfg_path)
                t = threading.Thread(
                    target=tail_file,
                    args=(logpath, engine),
                    daemon=True,
                    name="tailer:{}".format(Path(logpath).name),
                )
                t.start()
                threads.append(t)
            for t in threads:
                t.join()
    else:
        engine = RuleEngine(global_cfg, mixer)
        tail_stdin(engine)


if __name__ == "__main__":
    main()
