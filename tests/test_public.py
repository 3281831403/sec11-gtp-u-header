"""Public smoke tests for GTP-U header handling."""

from __future__ import annotations

import pytest

from gtpu import (
    encode_header,
    evaluate,
    header_mac,
    parse_header,
    parse_teid,
    pdu_step,
    rewrite_teid,
    verify_mac,
)

SECRET = "gtp-u-shared-secret-01"
TEID = "00000001"
PLAIN = "30ff000000000001"
SEQ = "32ff00060000000100070000beef"
PN_ONLY = "31ff00050000000100000000aa"
CHAIN = "36ff000d00000001000100010102aabb00000000cc"
PADDED = "36ff00110000002a000900020203aabbcc00000000000000dd"
TWO = "37ff001200000011010205010101aa000302bbcc000000000102"


def _ctx(packet=CHAIN, **extra):
    header = parse_header(packet)
    base = {
        "state": "tunneled",
        "event": "forward",
        "secret": SECRET,
        "teid": TEID,
        "exts": (1,),
        "auth": header_mac(header, SECRET),
    }
    base.update(extra)
    return base


def test_minimal_header_surface() -> None:
    header = parse_header(PLAIN)
    assert (header["version"], header["pt"], header["type"]) == (1, 1, 255)
    assert (header["e"], header["s"], header["pn"]) == (0, 0, 0)
    assert (header["length"], header["teid"]) == (0, TEID)
    assert (header["exts"], header["payload"]) == ((), "")
    assert parse_header(PLAIN.upper())["hex"] == PLAIN
    assert encode_header(header) == PLAIN
    long_payload = "30ff010000000001" + "aa" * 256
    assert len(parse_header(long_payload)["payload"]) == 512
    for bad in (
        "",
        "zzff000000000001",
        PLAIN[:-1],
        "30ff0000",
        "30ff000100000001",
        PLAIN + "00",
        "50ff000000000001",
        "20ff000000000001",
        "38ff000000000001",
        "3010000000000001",
    ):
        with pytest.raises(ValueError):
            parse_header(bad)


def test_optional_header_flags() -> None:
    seq = parse_header(SEQ)
    assert (seq["s"], seq["pn"], seq["seq"], seq["npdu"]) == (1, 0, 7, 0)
    assert (seq["next_ext"], seq["payload"]) == (0, "beef")
    assert encode_header(seq) == SEQ
    only_pn = parse_header(PN_ONLY)
    assert (only_pn["s"], only_pn["pn"], only_pn["seq"]) == (0, 1, 0)
    assert only_pn["length"] == 5
    assert only_pn["payload"] == "aa"
    assert encode_header(only_pn) == PN_ONLY
    for bad in (
        "31ff00060000000100070000beef",
        "32ff00060000000100070001beef",
    ):
        with pytest.raises(ValueError):
            parse_header(bad)


def test_extension_chain() -> None:
    chain = parse_header(CHAIN)
    assert chain["exts"] == ((1, "aabb"),)
    assert (chain["next_ext"], chain["payload"]) == (1, "cc")
    assert encode_header(chain) == CHAIN
    padded = parse_header(PADDED)
    assert padded["exts"] == ((2, "aabbcc"),)
    assert padded["payload"] == "dd"
    assert encode_header(padded) == PADDED
    assert encode_header(parse_header(TWO)) == TWO
    assert parse_header(TWO)["exts"] == ((1, "aa"), (3, "bbcc"))
    for bad in (
        "36ff001000000001000000010101aa000101bb0000000000",
        "36ff001000000001000000010301aa000201bb0000000000",
        "36ff001800000001000000010101aa000201bb000301cc000401dd00000000",
        "36ff000800000001000000010101aa00",
    ):
        with pytest.raises(ValueError):
            parse_header(bad)


def test_teid_rewrite_and_mac() -> None:
    assert parse_teid("DEADBEEF") == "deadbeef"
    assert rewrite_teid(SEQ, "DEADBEEF") == "32ff0006deadbeef00070000beef"
    assert rewrite_teid(rewrite_teid(SEQ, "deadbeef"), TEID) == SEQ
    with pytest.raises(ValueError):
        parse_teid("deadbee")
    with pytest.raises(ValueError):
        parse_teid("0xdeadbe")
    header = parse_header(CHAIN)
    mac = header_mac(header, SECRET)
    assert verify_mac(dict(header, auth=mac), SECRET) is True
    assert verify_mac(dict(header, auth=mac.upper()), SECRET) is True
    assert verify_mac(dict(header, auth=mac, payload="cd"), SECRET) is False
    assert verify_mac(dict(header, auth=mac, exts=((1, "aabc"),)),
                      SECRET) is False
    assert verify_mac(dict(header, auth=mac[:32]), SECRET) is False
    with pytest.raises(ValueError):
        header_mac(header, "short")


def test_ladder_and_pipeline() -> None:
    assert pdu_step("idle", "tunnel") == "tunneled"
    assert pdu_step("tunneled", "forward") == "forwarded"
    assert pdu_step("tunneled", "drop") == "dropped"
    assert pdu_step("forwarded", "release") == "released"
    for state in ("dropped", "released"):
        for event in ("tunnel", "forward", "drop", "release"):
            with pytest.raises(ValueError):
                pdu_step(state, event)
    with pytest.raises(ValueError):
        pdu_step("idle", "forward")
    out = evaluate(CHAIN, _ctx())
    assert out["verdict"] == "allow"
    assert out["stage"] == "settle"
    assert (out["state"], out["exts"], out["payload"]) == ("forwarded", (1,), "cc")
    assert out["auth_ok"] is True
    assert evaluate(CHAIN, _ctx(teid="00000002"))["reason"] == "teid_mismatch"
    assert evaluate(CHAIN, _ctx(exts=(2,)))["reason"] == "ext_mismatch"
    assert evaluate(CHAIN, _ctx(state="idle"))["reason"] == "event_mismatch"