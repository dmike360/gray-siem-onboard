"""Raw log formats: detection and decoding.

Most security products do not write JSON. They send CEF or LEEF over syslog, plain syslog,
or key=value lines. This module does two jobs:

1. detect_format(lines) guesses the wire format of pasted or captured sample lines. It
   recognises formats the pipeline can onboard (ONBOARDABLE) and some it can only identify
   (Windows event XML, Apache/Nginx access logs, IIS W3C, CSV). Those usually have a
   native Wazuh decoder, and the integration guide says so.
2. decode(line, fmt) turns one raw line into a dict. It mirrors the VRL functions the
   generated Vector pipeline uses (parse_json, parse_cef with translate_custom_fields,
   parse_syslog, parse_key_value), so the Python reference parser sees the same
   structure as parser.vrl. The VRL for each format is in VRL_DECODERS.

Fixtures for non-JSON formats store each raw line as {"_raw": "<line>", "_fixture": {...}}.
load_events() decodes them before any stage sees them.

Reference-executor limits, documented rather than hidden:
- RFC 3164 syslog has no year. Python assumes RFC3164_YEAR. Vector uses the current
  year and its configured timezone. Prefer a payload timestamp (CEF `rt`) or RFC 5424.
- Values are strings, as VRL's parsers return them. Only parse_syslog's procid is an integer.
- Empty values (CEF "fname= dvc=") are dropped after decoding, on both sides (VRL
  compact(string: true)), so an empty field never wins over a later field hint.
"""
from __future__ import annotations

import json
import re
from typing import Any

RAW_KEY = "_raw"
ONBOARDABLE = ("json", "cef", "leef", "syslog", "syslog_cef", "syslog_leef", "syslog_kv", "syslog_json", "kv")
DETECT_ONLY = ("windows_xml", "clf", "w3c", "csv", "text")
RFC3164_YEAR = 2026

DESCRIPTIONS = {
    "json": "JSON object per line",
    "cef": "ArcSight Common Event Format (CEF)",
    "leef": "IBM Log Event Extended Format (LEEF)",
    "syslog": "Syslog (RFC 3164/5424), free-text message",
    "syslog_cef": "CEF inside a syslog header",
    "syslog_leef": "LEEF inside a syslog header",
    "syslog_kv": "Syslog with key=value message",
    "syslog_json": "Syslog with a JSON message",
    "kv": "key=value pairs",
    "windows_xml": "Windows event XML",
    "clf": "Apache/Nginx access log (common/combined)",
    "w3c": "W3C extended (IIS)",
    "csv": "Comma-separated values",
    "text": "Unstructured text",
}

SYSLOG_SEVERITIES = ("emerg", "alert", "crit", "err", "warning", "notice", "info", "debug")
SYSLOG_FACILITIES = ("kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron",
                     "authpriv", "ftp", "ntp", "security", "console", "solaris-cron",
                     *(f"local{i}" for i in range(8)))
_MONTHS = {m: i for i, m in enumerate(("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct",
                                       "Nov", "Dec"), 1)}


class DecodeError(ValueError):
    pass


# ------------------------------------------------------------------ syslog

_PRI = r"(?:<(?P<pri>\d{1,3})>)?"
_RFC5424 = re.compile(_PRI + r"(?P<version>\d{1,2}) (?P<ts>\S+) (?P<host>\S+) (?P<app>\S+) (?P<proc>\S+) "
                      r"(?P<msgid>\S+) (?P<sd>-|(?:\[(?:[^\]\\]|\\.)*\])+) ?(?P<msg>.*)$", re.S)
_RFC3164 = re.compile(_PRI + r"(?P<mon>[A-Z][a-z]{2}) +(?P<day>\d{1,2}) (?P<time>\d{2}:\d{2}:\d{2}) "
                      r"(?P<host>\S+)(?: (?:(?P<app>[^\s\[:]+)(?:\[(?P<proc>[^\]]+)\])?: ?)?(?P<msg>.*))?$", re.S)
_SD_ELEMENT = re.compile(r"\[([^\s\]]+)((?:\s+[^=\s]+=\"(?:[^\"\\]|\\.)*\")*)\]")
_SD_PARAM = re.compile(r"([^=\s]+)=\"((?:[^\"\\]|\\.)*)\"")


def _pri(m: re.Match, out: dict) -> None:
    if m.group("pri") is not None:
        pri = int(m.group("pri"))
        out["facility"] = SYSLOG_FACILITIES[pri >> 3] if (pri >> 3) < len(SYSLOG_FACILITIES) else str(pri >> 3)
        out["severity"] = SYSLOG_SEVERITIES[pri & 7]


def _procid(value: str | None) -> Any:
    if value in (None, "-"):
        return None
    return int(value) if value.isdigit() else value


def parse_syslog(line: str) -> dict[str, Any]:
    """Mirror of VRL parse_syslog: RFC 5424 or RFC 3164. Header fields + message."""
    m = _RFC5424.match(line)
    if m:
        out: dict[str, Any] = {"version": int(m.group("version"))}
        _pri(m, out)
        nil = lambda v: None if v == "-" else v
        out.update(timestamp=nil(m.group("ts")), hostname=nil(m.group("host")), appname=nil(m.group("app")),
                   procid=_procid(m.group("proc")), msgid=nil(m.group("msgid")), message=m.group("msg"))
        for el in _SD_ELEMENT.finditer(m.group("sd")):
            out[el.group(1)] = {k: v.replace('\\"', '"') for k, v in _SD_PARAM.findall(el.group(2))}
        return {k: v for k, v in out.items() if v is not None}
    m = _RFC3164.match(line)
    if m:
        out = {}
        _pri(m, out)
        out["timestamp"] = (f"{RFC3164_YEAR}-{_MONTHS[m.group('mon')]:02d}-{int(m.group('day')):02d}"
                            f"T{m.group('time')}Z") if m.group("mon") in _MONTHS else None
        out.update(hostname=m.group("host"), appname=m.group("app"), procid=_procid(m.group("proc")),
                   message=m.group("msg") or "")
        return {k: v for k, v in out.items() if v is not None}
    raise DecodeError("not RFC 3164 or RFC 5424 syslog")


# ------------------------------------------------------------- CEF / LEEF

_CEF_KEY = re.compile(r"(?:^|(?<=\s))([A-Za-z0-9_.\[\]-]+)=")


def _split_header(text: str, count: int) -> list[str]:
    parts, cur, i = [], "", 0
    while i < len(text) and len(parts) < count:
        c = text[i]
        if c == "\\" and i + 1 < len(text):
            cur += text[i + 1]
            i += 2
            continue
        if c == "|":
            parts.append(cur)
            cur = ""
        else:
            cur += c
        i += 1
    if len(parts) < count:
        raise DecodeError(f"header has {len(parts)} of {count} fields")
    return parts + [text[i:]]


def _cef_extension(ext: str) -> dict[str, str]:
    keys = [m for m in _CEF_KEY.finditer(ext) if m.start() == 0 or ext[m.start() - 1] != "\\"]
    out: dict[str, str] = {}
    for n, m in enumerate(keys):
        end = keys[n + 1].start() if n + 1 < len(keys) else len(ext)
        val = ext[m.end():end].rstrip(" ")
        out[m.group(1)] = val.replace("\\=", "=").replace("\\n", "\n").replace("\\r", "\r").replace("\\\\", "\\")
    return out


def translate_custom_fields(d: dict[str, str]) -> dict[str, str]:
    """VRL translate_custom_fields: cs1Label=Safe Name cs1=X  ->  "Safe Name": X."""
    out = dict(d)
    for key in sorted(d):
        if key.endswith("Label") and key[:-5] in d and d[key]:
            out[d[key]] = d[key[:-5]]
            out.pop(key, None)
            out.pop(key[:-5], None)
    return out


def parse_cef(line: str) -> dict[str, str]:
    """Mirror of VRL parse_cef(translate_custom_fields: true). Text before 'CEF:' is ignored."""
    idx = line.find("CEF:")
    if idx < 0:
        raise DecodeError("no CEF: header")
    head = _split_header(line[idx + 4:], 7)
    out = dict(zip(("cefVersion", "deviceVendor", "deviceProduct", "deviceVersion", "deviceEventClassId",
                    "name", "severity"), head[:7]))
    out.update(translate_custom_fields(_cef_extension(head[7])))
    return out


def parse_leef(line: str) -> dict[str, str]:
    """LEEF 1.0 (tab-delimited) and 2.0 (delimiter given in the header, e.g. ^ or x09)."""
    idx = line.find("LEEF:")
    if idx < 0:
        raise DecodeError("no LEEF: header")
    head = _split_header(line[idx + 5:], 5)
    out = dict(zip(("leefVersion", "deviceVendor", "deviceProduct", "deviceVersion", "eventId"), head[:5]))
    rest, delim = head[5], "\t"
    if out["leefVersion"].startswith("2"):
        m = re.match(r"^(x[0-9A-Fa-f]{2}|[^|])\|(.*)$", rest, re.S)
        if m:
            d = m.group(1)
            delim = bytes.fromhex(d[1:]).decode() if d.startswith("x") else d
            rest = m.group(2)
    out.update(parse_key_value(rest, field_delimiter=delim))
    return out


# ---------------------------------------------------------------- key=value

def parse_key_value(text: str, field_delimiter: str = " ") -> dict[str, str]:
    """Mirror of VRL parse_key_value: k=v, quoted values, given field delimiter."""
    out: dict[str, str] = {}
    if field_delimiter == " ":
        for m in re.finditer(r'([^\s=]+)=("((?:[^"\\]|\\.)*)"|\S*)', text):
            out[m.group(1)] = m.group(3).replace('\\"', '"') if m.group(3) is not None else m.group(2)
        return out
    for part in text.split(field_delimiter):
        if "=" in part:
            k, v = part.split("=", 1)
            k, v = k.strip(), v.strip()
            if len(v) >= 2 and v[0] == v[-1] == '"':
                v = v[1:-1]
            if k:
                out[k] = v
    return out


def _kv_pairs(text: str) -> int:
    return len(re.findall(r'(?:^|\s)[A-Za-z_][\w.-]*=(?:"[^"]*"|\S*)', text))


# ------------------------------------------------------------------- decode

def _json_object(text: str) -> dict:
    obj = json.loads(text)
    if not isinstance(obj, dict):
        raise DecodeError("JSON value is not an object")
    return obj


def _drop_empty(value: Any) -> Any:
    if isinstance(value, dict):
        out = {k: _drop_empty(v) for k, v in value.items() if v != ""}
        return {k: v for k, v in out.items() if v != {}}
    return value


def decode(line: str, fmt: str) -> dict[str, Any]:
    """Decode one raw line. Syslog-wrapped formats keep the header under `syslog`."""
    if fmt == "json":
        return _json_object(line)
    return _drop_empty(_decode_text(line, fmt))


def _decode_text(line: str, fmt: str) -> dict[str, Any]:
    if fmt == "json":
        return _json_object(line)
    if fmt == "cef":
        return parse_cef(line)
    if fmt == "leef":
        return parse_leef(line)
    if fmt == "kv":
        return parse_key_value(line)
    if fmt in ("syslog_cef", "syslog_leef"):
        # Parse only the header in front of "CEF:"/"LEEF:" (an RFC 3164 parser would take "CEF" for the tag).
        marker = "CEF:" if fmt == "syslog_cef" else "LEEF:"
        idx = line.find(marker)
        if idx < 0:
            raise DecodeError(f"no {marker} header")
        try:
            s = parse_syslog(line[:idx])
        except DecodeError:
            s = {}
        s.pop("message", None)
        return {**(parse_cef(line) if fmt == "syslog_cef" else parse_leef(line)), "syslog": s}
    if fmt.startswith("syslog"):
        s = parse_syslog(line)
        msg = s.pop("message", "")
        if fmt == "syslog":
            return {"syslog": s, "message": msg}
        inner = {"syslog_kv": parse_key_value, "syslog_json": _json_object}[fmt](msg)
        return {**inner, "syslog": s}
    raise DecodeError(f"format {fmt!r} cannot be decoded by the pipeline (onboardable: {', '.join(ONBOARDABLE)})")


def decode_event(event: dict, fmt: str) -> dict:
    """Fixture event -> decoded event. JSON fixtures pass through; `_raw` lines are decoded."""
    if RAW_KEY not in event:
        return event
    out = decode(event[RAW_KEY], fmt)
    if "_fixture" in event:
        out["_fixture"] = event["_fixture"]
    return out


# ------------------------------------------------------------------- detect

_CLF = re.compile(r'^\S+ \S+ \S+ \[[^\]]+\] "(?:[A-Z]+ \S+(?: HTTP/[\d.]+)?|-)" \d{3} (?:\d+|-)')
_W3C = re.compile(r"^(#(Software|Version|Fields|Date):|\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} \S+ (GET|POST|PUT|HEAD|DELETE|OPTIONS) )")


def classify_line(line: str) -> str:
    s = line.strip()
    if not s:
        return "text"
    if s.startswith("{"):
        try:
            _json_object(s)
            return "json"
        except (ValueError, DecodeError):
            pass
    if s.startswith("<Event") or s.startswith("<?xml"):
        return "windows_xml" if "<EventID" in s or "schemas.microsoft.com/win/2004/08/events" in s else "text"
    syslog = None
    try:
        syslog = parse_syslog(s)
    except DecodeError:
        pass
    for marker, fmt in (("CEF:", "cef"), ("LEEF:", "leef")):
        idx = s.find(marker)
        if idx < 0:
            continue
        try:
            parse_cef(s) if fmt == "cef" else parse_leef(s)
        except DecodeError:
            continue
        if idx == 0:
            return fmt
        try:
            parse_syslog(s[:idx])
            return f"syslog_{fmt}"
        except DecodeError:
            return fmt
    if _CLF.match(s):
        return "clf"
    if _W3C.match(s):
        return "w3c"
    if syslog is not None:
        msg = syslog.get("message", "").strip()
        if msg.startswith("{"):
            try:
                _json_object(msg)
                return "syslog_json"
            except (ValueError, DecodeError):
                pass
        return "syslog_kv" if _kv_pairs(msg) >= 3 else "syslog"
    if _kv_pairs(s) >= 3:
        return "kv"
    if s.count(",") >= 3:
        return "csv"
    return "text"


def detect_format(lines: list[str]) -> dict[str, Any]:
    """Majority format over the non-blank lines: {format, confidence, per_line, onboardable}."""
    lines = [l for l in lines if l.strip()]
    if not lines:
        return {"format": "text", "confidence": 0.0, "per_line": [], "onboardable": False}
    per_line = [classify_line(l) for l in lines]
    counts: dict[str, int] = {}
    for f in per_line:
        counts[f] = counts.get(f, 0) + 1
    # syslog variants: a mix of plain and kv messages is still one syslog source
    best = max(sorted(counts), key=lambda f: counts[f])
    fmt_share = counts[best] / len(lines)
    return {"format": best, "confidence": round(fmt_share, 2), "per_line": per_line,
            "onboardable": best in ONBOARDABLE, "description": DESCRIPTIONS.get(best, best)}


# ---------------------------------------------------------------- VRL side

VRL_DECODERS = {
    "json": ". = object!(parse_json!(string!(.message)))",
    "cef": ". = parse_cef!(string!(.message), translate_custom_fields: true)",
    "kv": ". = parse_key_value!(string!(.message))",
    "leef": """h = parse_regex!(string!(.message), r'LEEF:(?P<leefVersion>[^|]*)\\|(?P<deviceVendor>[^|]*)\\|(?P<deviceProduct>[^|]*)\\|(?P<deviceVersion>[^|]*)\\|(?P<eventId>[^|]*)\\|(?P<rest>.*)')
delim = "\\t"
rest = h.rest
if starts_with(h.leefVersion, "2") {
  d = parse_regex(rest, r'^(?P<d>x[0-9A-Fa-f]{2}|[^|])\\|(?P<r>.*)$') ?? null
  if d != null {
    delim = if starts_with(d.d, "x") { decode_base16!(slice!(d.d, 1)) } else { d.d }
    rest = d.r
  }
}
kv = parse_key_value!(rest, field_delimiter: delim)
. = merge(kv, {"leefVersion": h.leefVersion, "deviceVendor": h.deviceVendor, "deviceProduct": h.deviceProduct, "deviceVersion": h.deviceVersion, "eventId": h.eventId})""",
}
_SYSLOG_HEAD = "s = parse_syslog!(string!(.message))\nmsg = string!(del(s.message))\n"


def _header_only(marker: str) -> str:
    # The syslog header is only the text before the CEF/LEEF marker, as in decode().
    return (f'm = string!(.message)\nidx = find(m, "{marker}") ?? 0\n'
            "s = object(parse_syslog(slice!(m, 0, idx)) ?? {}) ?? {}\ndel(s.message)\n")


VRL_DECODERS.update({
    "syslog": _SYSLOG_HEAD + '. = {"syslog": s, "message": msg}',
    "syslog_cef": _header_only("CEF:") + '. = merge(parse_cef!(m, translate_custom_fields: true), {"syslog": s})',
    "syslog_kv": _SYSLOG_HEAD + '. = merge(parse_key_value!(msg), {"syslog": s})',
    "syslog_json": _SYSLOG_HEAD + '. = merge(object!(parse_json!(msg)), {"syslog": s})',
    "syslog_leef": _header_only("LEEF:")
                   + VRL_DECODERS["leef"].replace(". = merge(kv,", '. = merge(merge(kv, {"syslog": s}),'),
})
# Drop empty values, as decode() does.
VRL_DECODERS = {k: v if k == "json" else v + "\n. = compact(., string: true, array: false)"
                for k, v in VRL_DECODERS.items()}
