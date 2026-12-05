"""GTP-U header handling for the 5G N3 user plane.

A packet is a lowercase hex string.  Octet zero carries the version, the
protocol type, a spare bit and the E, S and PN flags.  Octet one is the G-PDU
message type, octets two and three hold the big endian length of everything
after the mandatory eight octet header, and octets four to seven hold the
tunnel endpoint identifier.  The optional four octet header appears when any of
E, S or PN is set and carries the sequence number, the N-PDU number and the
next extension type.  When E is set a chain of four octet aligned extension
blocks follows and ends with an all zero block.

``evaluate`` walks parse, teid, ext, mac, state, transition and settle.
"""

from __future__ import annotations

import hashlib
import hmac

VERSION = "1"
MANDATED_VERSION = 1
GPDU = 0xFF
MAX_OCTETS = 65535
MAX_EXT = 3
MAX_EXT_LEN = 6
MIN_SECRET = 16
MAX_SECRET = 64
STATES = ("idle", "tunneled", "forwarded", "dropped", "released")
EVENTS = ("tunnel", "forward", "drop", "release")
TERMINAL = ("dropped", "released")
_HEADER = 8
_OPTIONAL = 4
_HEX = set("0123456789abcdef")
_TRANSITIONS = {
    ("idle", "tunnel"): "tunneled",
    ("tunneled", "forward"): "forwarded",
    ("tunneled", "drop"): "dropped",
    ("forwarded", "drop"): "dropped",
    ("forwarded", "release"): "released",
}
_NEED_STATE = {
    "tunnel": ("idle",),
    "forward": ("tunneled",),
    "drop": ("tunneled", "forwarded"),
    "release": ("forwarded",),
}
_ERROR = "invalid gtp-u packet"
_EMPTY = {
    "verdict": "none",
    "stage": "parse",
    "reason": "malformed",
    "teid": None,
    "type": None,
    "seq": None,
    "exts": None,
    "payload": None,
    "auth_ok": False,
    "state": None,
}


def _lower(value):
    if not isinstance(value, str):
        raise ValueError(_ERROR)
    return value.lower()


def _blob(text):
    body = _lower(text)
    if not body or len(body) % 2 or set(body) - _HEX:
        raise ValueError(_ERROR)
    return bytes.fromhex(body)


def _hexbytes(value):
    text = _lower(value)
    if len(text) % 2 or set(text) - _HEX:
        raise ValueError(_ERROR)
    return bytes.fromhex(text)


def parse_teid(value):
    """Return one tunnel endpoint identifier as eight lowercase hex digits."""
    text = _lower(value)
    if len(text) != 8 or set(text) - _HEX:
        raise ValueError(_ERROR)
    return text


def _chain(body, offset):
    """Return the four octet aligned extension blocks and the payload offset."""
    exts = []
    previous = 0
    while True:
        if offset + _OPTIONAL > len(body):
            raise ValueError(_ERROR)
        block = body[offset:offset + _OPTIONAL]
        if block[0] == 0:
            if any(block[1:]):
                raise ValueError(_ERROR)
            return exts, offset + _OPTIONAL
        if len(exts) >= MAX_EXT:
            raise ValueError(_ERROR)
        kind = block[0]
        if kind <= previous:
            raise ValueError(_ERROR)
        size = block[1]
        if size > MAX_EXT_LEN:
            raise ValueError(_ERROR)
        span = _OPTIONAL * ((2 + size + _OPTIONAL - 1) // _OPTIONAL)
        if offset + span > len(body):
            raise ValueError(_ERROR)
        if any(body[offset + 2 + size:offset + span]):
            raise ValueError(_ERROR)
        exts.append((kind, body[offset + 2:offset + 2 + size].hex()))
        previous = kind
        offset += span


def parse_header(text):
    """Return one decoded G-PDU with optional part, chain and payload."""
    raw = _blob(text)
    if len(raw) < _HEADER:
        raise ValueError(_ERROR)
    first = raw[0]
    version = (first >> 5) & 0x07
    if version != MANDATED_VERSION:
        raise ValueError(_ERROR)
    if not first & 0x10:
        raise ValueError(_ERROR)
    if first & 0x08:
        raise ValueError(_ERROR)
    flags = first & 0x07
    e = (flags >> 2) & 0x01
    s = (flags >> 1) & 0x01
    pn = flags & 0x01
    msgtype = raw[1]
    if msgtype != GPDU:
        raise ValueError(_ERROR)
    length = int.from_bytes(raw[2:4], "big")
    if len(raw) != _HEADER + length:
        raise ValueError(_ERROR)
    body = raw[_HEADER:]
    seq = 0
    npdu = 0
    nxt = 0
    offset = 0
    if e or s or pn:
        if len(body) < _OPTIONAL:
            raise ValueError(_ERROR)
        seq = int.from_bytes(body[0:2], "big")
        npdu = body[2]
        nxt = body[3]
        offset = _OPTIONAL
    if s == 0 and seq != 0:
        raise ValueError(_ERROR)
    if pn == 0 and npdu != 0:
        raise ValueError(_ERROR)
    exts = []
    if e:
        exts, offset = _chain(body, offset)
    elif nxt != 0:
        raise ValueError(_ERROR)
    return {
        "version": version,
        "pt": 1,
        "e": e,
        "s": s,
        "pn": pn,
        "type": msgtype,
        "length": length,
        "teid": raw[4:8].hex(),
        "seq": seq,
        "npdu": npdu,
        "next_ext": nxt,
        "exts": tuple(exts),
        "payload": body[offset:].hex(),
        "hex": raw.hex(),
    }


def encode_header(record):
    """Return the canonical lowercase hex for one header record."""
    if not isinstance(record, dict):
        raise ValueError(_ERROR)
    try:
        e = int(record["e"])
        s = int(record["s"])
        pn = int(record["pn"])
        msgtype = int(record["type"])
        teid = parse_teid(record["teid"])
        seq = int(record["seq"])
        npdu = int(record["npdu"])
        exts = tuple(record["exts"])
        payload = _hexbytes(record["payload"])
        nxt = int(record.get("next_ext", exts[0][0] if exts else 0))
    except (KeyError, TypeError, ValueError, IndexError):
        raise ValueError(_ERROR) from None
    for flag in (e, s, pn):
        if flag not in (0, 1):
            raise ValueError(_ERROR)
    if msgtype != GPDU:
        raise ValueError(_ERROR)
    if not 0 <= seq <= 0xFFFF or not 0 <= npdu <= 0xFF:
        raise ValueError(_ERROR)
    if not 0 <= nxt <= 0xFF:
        raise ValueError(_ERROR)
    if s == 0 and seq != 0:
        raise ValueError(_ERROR)
    if pn == 0 and npdu != 0:
        raise ValueError(_ERROR)
    if e == 0 and nxt != 0:
        raise ValueError(_ERROR)
    if len(exts) > MAX_EXT:
        raise ValueError(_ERROR)
    body = bytearray()
    if e or s or pn:
        body += seq.to_bytes(2, "big")
        body.append(npdu)
        body.append(nxt)
    previous = 0
    if exts and not e:
        raise ValueError(_ERROR)
    for pair in exts:
        kind = int(pair[0])
        content = _hexbytes(pair[1])
        if kind <= previous or kind == 0 or len(content) > MAX_EXT_LEN:
            raise ValueError(_ERROR)
        span = _OPTIONAL * ((2 + len(content) + _OPTIONAL - 1) // _OPTIONAL)
        body.append(kind)
        body.append(len(content))
        body += content
        body += bytes(span - 2 - len(content))
        previous = kind
    if e:
        body += bytes(_OPTIONAL)
    total = len(body) + len(payload)
    if total > MAX_OCTETS:
        raise ValueError(_ERROR)
    packet = bytearray()
    packet.append((MANDATED_VERSION << 5) | 0x10 | (e << 2) | (s << 1) | pn)
    packet.append(msgtype)
    packet += total.to_bytes(2, "big")
    packet += bytes.fromhex(teid)
    packet += body
    packet += payload
    text = packet.hex()
    parse_header(text)
    return text


def rewrite_teid(text, teid):
    """Return the same packet with a replaced tunnel endpoint identifier."""
    record = parse_header(text)
    value = parse_teid(teid)
    raw = bytearray.fromhex(record["hex"])
    raw[4:8] = bytes.fromhex(value)
    return raw.hex()


def header_mac(record, secret):
    """Return the HMAC-SHA256 hex binding the header, the chain and the payload."""
    if not isinstance(secret, str) or not MIN_SECRET <= len(secret) <= MAX_SECRET:
        raise ValueError(_ERROR)
    if not isinstance(record, dict):
        raise ValueError(_ERROR)
    try:
        chain = ",".join(
            "%02x:%s" % (int(pair[0]), _hexbytes(pair[1]).hex())
            for pair in tuple(record["exts"])
        )
        payload = _hexbytes(record["payload"]).hex()
        raw = "|".join(
            (
                parse_teid(record["teid"]),
                "%02x" % int(record["type"]),
                "%04x" % int(record["seq"]),
                "%02x" % int(record["npdu"]),
                chain,
                payload,
            )
        ).encode("utf-8")
    except (KeyError, TypeError, ValueError):
        raise ValueError(_ERROR) from None
    return hmac.new(secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()


def verify_mac(record, secret):
    """Return True only when the whole header MAC matches."""
    if not isinstance(record, dict):
        raise ValueError(_ERROR)
    given = record.get("auth")
    if not isinstance(given, str):
        return False
    given = given.lower()
    if len(given) != 64 or set(given) - _HEX:
        return False
    return hmac.compare_digest(given, header_mac(record, secret))


def pdu_step(state, event):
    """Return the successor tunnel state; dropped and released are final."""
    if state not in STATES or event not in EVENTS:
        raise ValueError(_ERROR)
    if state in TERMINAL:
        raise ValueError(_ERROR)
    if state not in _NEED_STATE[event]:
        raise ValueError(_ERROR)
    try:
        return _TRANSITIONS[(state, event)]
    except KeyError:
        raise ValueError(_ERROR) from None


def evaluate(text, ctx):
    """Walk the ordered stages and return one atomic tunnel verdict."""
    result = dict(_EMPTY)
    try:
        record = parse_header(text)
    except (ValueError, TypeError):
        return result
    result["teid"] = record["teid"]
    result["type"] = record["type"]
    result["seq"] = record["seq"]
    result["exts"] = tuple(kind for kind, _ in record["exts"])
    result["payload"] = record["payload"]

    result["stage"] = "teid"
    result["reason"] = "teid_mismatch"
    try:
        if not isinstance(ctx, dict):
            raise TypeError
        teid = parse_teid(ctx["teid"])
    except (ValueError, KeyError, TypeError):
        return result
    if record["teid"] != teid:
        return result

    result["stage"] = "ext"
    result["reason"] = "ext_mismatch"
    expected = ctx.get("exts")
    if expected is not None:
        try:
            wanted = tuple(int(item) for item in expected)
        except (TypeError, ValueError):
            return result
        if wanted != result["exts"]:
            return result

    result["stage"] = "mac"
    result["reason"] = "bad_mac"
    try:
        auth = ctx["auth"]
        if not isinstance(auth, str):
            return result
        auth = auth.lower()
        if len(auth) != 64 or set(auth) - _HEX:
            return result
        signed = verify_mac(dict(record, auth=auth), ctx["secret"])
    except (ValueError, KeyError, TypeError):
        return result
    if not signed:
        return result
    result["auth_ok"] = True

    result["stage"] = "state"
    result["reason"] = "event_mismatch"
    try:
        state = ctx["state"]
        event = ctx["event"]
    except (KeyError, TypeError):
        return result
    if state not in STATES or event not in EVENTS:
        return result
    if state not in _NEED_STATE[event]:
        return result
    result["state"] = state

    result["stage"] = "transition"
    result["reason"] = "bad_transition"
    try:
        settled = pdu_step(state, event)
    except ValueError:
        return result
    result["state"] = settled

    result["stage"] = "settle"
    result["reason"] = ""
    result["verdict"] = "allow"
    return result


__all__ = [
    "VERSION",
    "MAX_EXT",
    "MAX_EXT_LEN",
    "MIN_SECRET",
    "MAX_SECRET",
    "STATES",
    "EVENTS",
    "parse_teid",
    "parse_header",
    "encode_header",
    "rewrite_teid",
    "header_mac",
    "verify_mac",
    "pdu_step",
    "evaluate",
]
