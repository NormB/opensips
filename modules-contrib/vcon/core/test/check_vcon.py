"""Validate the containers test_build.c wrote, and check README 6/7 rules.

Run with python3 -I.  Exit 1 on any failure.
"""
import base64
import json
import os
import re
import sys

from jsonschema import Draft7Validator, FormatChecker

HERE = os.path.dirname(os.path.abspath(__file__))
SCHEMA = json.load(open(os.path.join(HERE, "schema", "vcon_json_schema-05.json")))
VALIDATOR = Draft7Validator(SCHEMA, format_checker=FormatChecker())
UUID = "01a28484-69fb-8000-826e-31e807de07dc"

# core-05 Appendix D (CDDL) regular expressions the JSON schema does not check
RE = {
    "date": r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z",
    "uuid": r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}",
    "url": r"https://.+",
    "hash": r"[a-z0-9]+-[A-Za-z0-9_-]+",
    "mt": r"[A-Za-z0-9!#$&^_.+-]+/[A-Za-z0-9!#$&^_.+-]+(;.*)?",
    "b64u": r"[A-Za-z0-9_-]*",
}

DEFS = SCHEMA.get("definitions", {})
SIP_SIGNALING_DIALOG = {"sip_call_id", "sip_from_tag", "sip_to_tag", "sip_cseq"}
ALLOWED = {
    "top": set(SCHEMA["properties"]),
    "party": set(DEFS["Party"]["properties"]),
    "session": set(DEFS["Session"]["properties"]),
    "dialog": set(DEFS["Dialog"]["properties"]) | SIP_SIGNALING_DIALOG,
    "attachment": set(DEFS["Attachment"]["properties"]),
}

fails = 0
run = 0


def strict_members(v):
    """Members core-05 does not define (the -05 CDDL is strict; the schema is not)."""
    extra = [k for k in v if k not in ALLOWED["top"]]
    for kind, key in (("party", "parties"), ("session", "sessions"),
                      ("dialog", "dialog"), ("attachment", "attachments")):
        for i, o in enumerate(v.get(key, [])):
            extra += [f"{key}[{i}].{k}" for k in o if k not in ALLOWED[kind]]
    return extra


def check(cond, what):
    global fails, run
    run += 1
    if not cond:
        fails += 1
        print("FAIL", what)


def load(name):
    path = os.path.join(HERE, "out", name + ".vcon")
    try:
        with open(path, "rb") as f:
            raw = f.read()
        return json.loads(raw.decode("utf-8"))
    except Exception as e:  # noqa: BLE001 - report and count
        check(False, f"{name}: not JSON ({e})")
        return None


def common(name, v):
    """Rules every container must satisfy."""
    errs = list(VALIDATOR.iter_errors(v))
    check(not errs, f"{name}: schema: " + "; ".join(e.message[:100] for e in errs[:3]))
    extra = strict_members(v)
    check(not extra, f"{name}: members core-05 does not define: {extra}")
    check(v.get("vcon") == "0.5.0", f"{name}: vcon 0.5.0")
    check(re.fullmatch(RE["uuid"], v.get("uuid", "")) is not None, f"{name}: uuid form")
    check(re.fullmatch(RE["date"], v.get("created_at", "")) is not None, f"{name}: created_at form")
    check(v.get("extensions") == ["sip-signaling"], f"{name}: extensions")
    check("critical" not in v, f"{name}: no critical")
    p = v.get("parties", [])
    check(len(p) == 3, f"{name}: three parties")
    if len(p) == 3:
        check(p[2] == {"type": "organization", "name": "proxy-1.example.com"}, f"{name}: recorder party")
        for i in (0, 1):
            if "name" in p[i]:
                check(p[i].get("validation") == "none", f"{name}: party {i} validation none")
    s = v.get("sessions", [])
    check(len(s) == 1, f"{name}: one session")
    if s:
        check(s[0].get("parties") == [0, 1], f"{name}: session parties [0,1]")
        check(s[0].get("start") == "2026-12-17T15:00:00.000Z", f"{name}: session start = INVITE")
        check(s[0].get("dialog") == list(range(len(v.get("dialog", [])))), f"{name}: session dialog indexes")
    for i, d in enumerate(v.get("dialog", [])):
        for k in ("start",):
            if k in d:
                check(re.fullmatch(RE["date"], d[k]) is not None, f"{name}: dialog[{i}].{k}")
        if "url" in d:
            check(re.fullmatch(RE["url"], d["url"]) is not None, f"{name}: dialog[{i}] https url")
            check("content_hash" in d, f"{name}: dialog[{i}] url needs content_hash")
        if "content_hash" in d:
            check(re.fullmatch(RE["hash"], d["content_hash"]) is not None, f"{name}: dialog[{i}] hash form")
        if "mediatype" in d:
            check(re.fullmatch(RE["mt"], d["mediatype"]) is not None, f"{name}: dialog[{i}] mediatype form")
        if d.get("encoding") == "base64url":
            check(re.fullmatch(RE["b64u"], d.get("body", "")) is not None, f"{name}: dialog[{i}] base64url body")
    for i, a in enumerate(v.get("attachments", [])):
        check(a.get("party") == 2, f"{name}: attachment[{i}] party = recorder")
        check(a.get("session") == 0, f"{name}: attachment[{i}] session 0")
        check(a.get("mediatype") == "application/json", f"{name}: attachment[{i}] mediatype")


def media_status(v):
    a = [x for x in v.get("attachments", []) if x.get("purpose") == "media_status"]
    return a[0]["body"] if len(a) == 1 else None


def main():
    try:
        v = load("answered_url")
        if v is not None:
            common("answered_url", v)
            d = v["dialog"]
            check(len(d) == 1 and d[0]["type"] == "recording", "answered_url: one recording")
            d = d[0]
            check(d.get("start") == "2026-12-17T15:00:03.900Z", "answered_url: start = stream start")
            check(d.get("duration") == 60.1, "answered_url: duration from file")
            check(d.get("parties") == [0, 1], "answered_url: mono mix parties [0,1]")
            check(d.get("mediatype") == "audio/x-wav", "answered_url: mediatype")
            check(d.get("filename") == UUID + "-mix.wav", "answered_url: filename")
            check(d.get("url") == "https://media.example.com/rec/" + UUID + "-mix.wav", "answered_url: url")
            check("body" not in d and "encoding" not in d, "answered_url: no inline body")
            check(d.get("sip_call_id") == "a84b4c76e66710@pc33.example.com", "answered_url: sip_call_id")
            check(d.get("sip_from_tag") == "1928301774" and d.get("sip_to_tag") == "a6c85cf", "answered_url: tags")
            check(v["sessions"][0].get("duration") == 64, "answered_url: session duration")
            check(v["sessions"][0].get("session_id") == {"local": "ab30317f1a784dc48ff824d0d3715d86",
                                                          "remote": "47755a9de7794ba387653f2099600ef2"},
                  "answered_url: session_id object")
            p = v["parties"]
            check(p[0].get("sip") == "sip:+15551230001@example.com", "answered_url: caller sip")
            check(p[0].get("tel") == "+15551230001", "answered_url: caller tel")
            check(p[0].get("name") == 'Alice "A" \\ Smith', "answered_url: caller name escaped round trip")
            check(p[1].get("sip") == "sip:bob@example.com" and "tel" not in p[1], "answered_url: callee")
            check("name" not in p[1] and "validation" not in p[1], "answered_url: no callee name, no validation")
            check("attachments" not in v, "answered_url: no media_status when media ok")

    except (KeyError, IndexError, TypeError, ValueError) as e:
        check(False, f"answered_url: structure ({e!r})")

    try:
        v = load("answered_channels")
        if v is not None:
            common("answered_channels", v)
            check(v["dialog"][0].get("parties") == [[0, 1], [0, 1]], "answered_channels: N entries, no mapping claimed")

    except (KeyError, IndexError, TypeError, ValueError) as e:
        check(False, f"answered_channels: structure ({e!r})")

    try:
        v = load("answered_inline")
        if v is not None:
            common("answered_inline", v)
            d = v["dialog"][0]
            check("url" not in d, "answered_inline: no url")
            check(d.get("encoding") == "base64url", "answered_inline: encoding")
            body = d.get("body", "")
            check("=" not in body, "answered_inline: unpadded")
            raw = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
            check(raw == bytes(i % 256 for i in range(300)), "answered_inline: body round trip")

    except (KeyError, IndexError, TypeError, ValueError) as e:
        check(False, f"answered_inline: structure ({e!r})")

    try:
        v = load("answered_single")
        if v is not None:
            common("answered_single", v)
            d = v["dialog"]
            check(len(d) == 2, "answered_single: two dialogs")
            if len(d) == 2:
                check(d[0].get("parties") == 0, "answered_single: attributed stream")
                check("parties" not in d[1], "answered_single: unattributed stream has no parties")
                check(d[1].get("mediatype") == "audio/x-mp3", "answered_single: mp3 mediatype")
                check("duration" not in d[1], "answered_single: unknown duration omitted")

    except (KeyError, IndexError, TypeError, ValueError) as e:
        check(False, f"answered_single: structure ({e!r})")

    try:
        v = load("answered_missing")
        if v is not None:
            common("answered_missing", v)
            d = v["dialog"]
            check(len(d) == 1 and d[0]["type"] == "recording", "answered_missing: placeholder recording")
            if d:
                d = d[0]
                for k in ("url", "body", "content_hash", "mediatype", "filename", "encoding"):
                    check(k not in d, f"answered_missing: no {k}")
                check(d.get("start") == "2026-12-17T15:00:04.000Z", "answered_missing: start = answer")
                check(d.get("duration") == 60, "answered_missing: duration = end - answer")
                check(d.get("parties") == [0, 1], "answered_missing: parties")
            check(media_status(v) == {"status": "missing",
                                      "reason": "media did not arrive within media_wait (120 s)"},
                  "answered_missing: media_status body")
            a = v.get("attachments", [{}])[0]
            check(a.get("encoding") == "json" and a.get("start") == v["created_at"], "answered_missing: attachment fields")

    except (KeyError, IndexError, TypeError, ValueError) as e:
        check(False, f"answered_missing: structure ({e!r})")

    try:
        v = load("answered_no_media")
        if v is not None:
            common("answered_no_media", v)
            check(media_status(v) == {"status": "not_recorded", "reason": "no-media requested"},
                  "answered_no_media: media_status")

    except (KeyError, IndexError, TypeError, ValueError) as e:
        check(False, f"answered_no_media: structure ({e!r})")

    try:
        v = load("failed_busy")
        if v is not None:
            common("failed_busy", v)
            d = v["dialog"]
            check(len(d) == 1, "failed_busy: one dialog")
            if d:
                d = d[0]
                check(d.get("type") == "incomplete", "failed_busy: incomplete")
                check(d.get("disposition") == "busy", "failed_busy: busy")
                check(d.get("parties") == 0, "failed_busy: caller only")
                check(d.get("start") == "2026-12-17T15:00:00.000Z", "failed_busy: start = INVITE")
                check(d.get("duration") == 2.5, "failed_busy: setup duration")
                for k in ("mediatype", "filename", "url", "body", "content_hash"):
                    check(k not in d, f"failed_busy: no {k}")
                check("sip_to_tag" not in d, "failed_busy: empty to-tag omitted")
            check("attachments" not in v, "failed_busy: no media_status")

    except (KeyError, IndexError, TypeError, ValueError) as e:
        check(False, f"failed_busy: structure ({e!r})")

    try:
        v = load("hostile_fields")
        if v is not None:
            common("hostile_fields", v)
            p = v["parties"]
            check("name" not in p[0] and "validation" not in p[0], "hostile_fields: invalid caller name dropped")
            check("sip" not in p[1], "hostile_fields: callee uri with NUL dropped")
            check(p[1].get("name") == "Bob\r\nInjected: header", "hostile_fields: CRLF escaped, kept")
            check("session_id" not in v["sessions"][0], "hostile_fields: bad session-id omitted")
            check(all("sip_call_id" not in d for d in v["dialog"]), "hostile_fields: invalid call-id dropped")

    except (KeyError, IndexError, TypeError, ValueError) as e:
        check(False, f"hostile_fields: structure ({e!r})")

    try:
        v = load("stream_inline")
        if v is not None:
            common("stream_inline", v)
            body = v["dialog"][0].get("body", "")
            raw = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
            check(len(raw) == 3 * 1024 * 1024 + 1, "stream_inline: full length")
            check(raw[:4] == bytes([0, 7, 14, 21]) and raw[-1] == ((3 * 1024 * 1024) * 7) % 256,
                  "stream_inline: content intact")
    except (KeyError, IndexError, TypeError, ValueError) as e:
        check(False, f"stream_inline: structure ({e!r})")

    # the validator itself must reject known-bad containers (schema or CDDL regex)
    neg = os.path.join(HERE, "negative")
    for f in sorted(os.listdir(neg)):
        v = json.load(open(os.path.join(neg, f)))
        bad = bool(list(VALIDATOR.iter_errors(v))) or bool(strict_members(v))
        for d in v.get("dialog", []):
            if "url" in d and not re.fullmatch(RE["url"], d["url"]):
                bad = True
        check(bad, f"negative/{f}: rejected")

    print(f"vcon checks: {run} run, {fails} failed")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
