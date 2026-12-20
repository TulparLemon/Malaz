"""Bounded 64-dim decompressed /FlateDecode PDF feature extractor (Spec 029, DET-009a).

Layer 3 module (reuses :mod:`malaz.pipelines.pdf_streams`,
:mod:`malaz.pipelines.pdf_javascript`, :mod:`malaz.pipelines.pdf_links`,
:mod:`malaz.core.binary_iocs`, :mod:`malaz.core.eml_parser`, and
:mod:`malaz.core.entropy`). Zero ``gui``/``workers``/``PySide6`` imports and
zero plaintext URLs, filenames, or hashes stored in the output vector.

Exact 64-dim feature layout (``float32[64]``):
* ``[0..15]``  Block A: Object/filter/structure counts (capped at 10_000, ``log1p``)
* ``[16..35]`` Block B: Decompressed stream stats, URI categories & action counters
* ``[36..47]`` Block C: Lure/layout/structural anomalies (pages, Tr3, white text, EOF)
* ``[48..63]`` Block D: Decompressed JS/script token density & deobf limit flag

Tri-State completeness (Spec 029 section 2): ANY truncation, decode error,
encryption, or budget guard marks the affected block(s) ``NaN`` AND sets a
non-empty ``skip_reason`` so ``PdfPipeline`` always emits ``PDF_DECOMP_ML_SKIPPED``
(never silent partial values or unmarked clean results).
"""

from __future__ import annotations

import ipaddress
import math
import re
import time
from contextlib import suppress
from typing import Any

import numpy as np

from ..core.binary_iocs import host_of_url
from ..core.eml_parser import _RISKY_TLDS, _SHORTENERS
from ..core.entropy import shannon_entropy
from ..core.pdf_decomp_ml import (
    PDF_DECOMP_ML_DEADLINE_SECONDS,
    PDF_DECOMP_ML_FEATURE_DIM,
)
from .pdf_javascript import extract_pdf_js
from .pdf_links import decode_pdf_uri
from .pdf_streams import (
    PDF_TEXT_OP_RE,
    has_pdf_text_ops,
    has_white_fill_text,
    read_stream_bounded,
    warn_is_bomb,
)

# Spec 029 section 3 Bomb & DoS Guards
MAX_INPUT_BYTES: int = 64 * 1024 * 1024
MAX_OBJECTS: int = 10_000
MAX_PAGES: int = 500
MAX_STREAMS: int = 256
MAX_FILTER_DEPTH: int = 4
MAX_DECOMP_BYTES_TOTAL: int = 16 * 1024 * 1024
MAX_SINGLE_STREAM_BYTES: int = 4 * 1024 * 1024
MAX_STREAM_RATIO: float = 100.0
MAX_CONTENT_STREAM_OPS: int = 200_000
MAX_PAGE_STREAMS: int = 32
MAX_PAGE_ANNOTS: int = 256
MAX_PAGE_XOBJS: int = 64
MAX_JS_ANALYSIS_BYTES: int = 256 * 1024

_OTHER_SCHEMES: tuple[str, ...] = ("mailto:", "data:", "file:", "ftp:")
_URI_IN_STREAM_RE = re.compile(
    rb"(?:https?|ftp|file)://[^\s<>()\[\]\"']{1,512}",
    re.IGNORECASE,
)
_TR3_RE = re.compile(rb"(?:^|[\s\r\n])3\s+Tr(?![A-Za-z0-9_])")
_TOKEN_OP_RE = re.compile(rb"[A-Za-z'\"]{1,8}")
_WS_CHARS = frozenset(" \t\r\n\f\v")

# Linear O(N) JS/script token detectors (Block D [52..62]) - no nested quantifiers.
_JS_TOKEN_RES: tuple[tuple[int, re.Pattern[str]], ...] = (
    (52, re.compile(r"\beval\s*\(", re.IGNORECASE)),
    (53, re.compile(r"\bunescape\s*\(", re.IGNORECASE)),
    (54, re.compile(r"fromCharCode", re.IGNORECASE)),
    (55, re.compile(r"launchURL", re.IGNORECASE)),
    (56, re.compile(r"exportDataObject", re.IGNORECASE)),
    (57, re.compile(r"util\.printf", re.IGNORECASE)),
    (58, re.compile(r"ActiveXObject|WScript\.Shell", re.IGNORECASE)),
    (59, re.compile(r"powershell|pwsh", re.IGNORECASE)),
    (60, re.compile(r"https?://", re.IGNORECASE)),
    (61, re.compile(r"[A-Za-z0-9+/]{64,}={0,2}")),
    (62, re.compile(r"(?:\\x[0-9A-Fa-f]{2}){4,}|(?:%[0-9A-Fa-f]{2}){6,}")),
)

_BLOCK_A_FILTERS: dict[str, int] = {
    "/FlateDecode": 1,
    "/ASCIIHexDecode": 2,
    "/ASCII85Decode": 3,
    "/LZWDecode": 4,
    "/JBIG2Decode": 5,
}
_BLOCK_B_ACTIONS: dict[str, int] = {
    "/Launch": 30,
    "/GoToR": 31,
    "/GoToE": 31,
    "/SubmitForm": 32,
    "/ImportData": 33,
    "/RichMediaExecute": 34,
    "/JavaScript": 35,
}


def _cap_log1p(val: float, cap: float = float(MAX_OBJECTS)) -> float:
    return math.log1p(max(0.0, min(val, cap)))


def _is_ip_literal(host: str) -> bool:
    candidate = host.strip("[]")
    if not candidate:
        return False
    try:
        ipaddress.ip_address(candidate)
        return True
    except ValueError:
        return False


def _classify_uri_into(uri: str, counters: dict[str, int]) -> None:
    low = uri.strip().lower()
    if not low:
        return
    counters["total"] += 1
    if low.startswith("http://"):
        counters["http"] += 1
    elif low.startswith("https://"):
        counters["https"] += 1
    elif any(low.startswith(pref) for pref in _OTHER_SCHEMES):
        counters["other"] += 1
        return
    else:
        return
    host = (host_of_url(low) or "").lower().rstrip(".")
    if not host:
        return
    if _is_ip_literal(host):
        counters["ip"] += 1
    if host in _SHORTENERS:
        counters["shortener"] += 1
    if "xn--" in host:
        counters["punycode"] += 1
    if any(host.endswith(tld) for tld in _RISKY_TLDS):
        counters["risky_tld"] += 1


def _safe_float(obj: Any) -> float | None:
    try:
        val = float(obj)
        return val if math.isfinite(val) else None
    except Exception:
        return None


def _rect_area(rect_obj: Any) -> float:
    try:
        if rect_obj is None or len(rect_obj) != 4:
            return 0.0
        vals = [_safe_float(v) for v in rect_obj]
        if any(v is None for v in vals):
            return 0.0
        x0, y0, x1, y1 = (
            float(vals[0]),  # type: ignore[arg-type]
            float(vals[1]),  # type: ignore[arg-type]
            float(vals[2]),  # type: ignore[arg-type]
            float(vals[3]),  # type: ignore[arg-type]
        )
        return abs(x1 - x0) * abs(y1 - y0)
    except Exception:
        return 0.0


def _median(vals: list[float]) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    n = len(s)
    mid = n // 2
    return s[mid] if (n % 2 == 1) else 0.5 * (s[mid - 1] + s[mid])


def _extract_filter_names(obj: Any, pikepdf: Any) -> list[str]:
    try:
        flt = obj.get(pikepdf.Name.Filter)
    except Exception:
        return []
    if flt is None:
        return []
    try:
        if isinstance(flt, pikepdf.Array):
            return [str(item) for item in flt]
        return [str(flt)]
    except Exception:
        return []


def _record_raw_byte_anomalies(data: bytes, vec: np.ndarray) -> None:
    # C-speed byte counts (zero findall list allocation on up to 64 MiB inputs).
    eof_count = data.count(b"%%EOF")
    trailer_count = data.count(b"trailer")
    startxref_count = data.count(b"startxref")
    vec[44] = _cap_log1p(float(max(0, eof_count - 1)))
    has_objstm_raw = b"/ObjStm" in data
    trailer_anom = (
        1.0
        if (not has_objstm_raw and trailer_count == 0)
        or (startxref_count > 0 and trailer_count > startxref_count + 2)
        else 0.0
    )
    vec[45] = trailer_anom
    last_eof = data.rfind(b"%%EOF")
    eof_anom = 1.0 if (last_eof < 0 or (len(data) - (last_eof + 5)) > 1024) else 0.0
    vec[46] = eof_anom


def _fill_block_d_from_js(js_chunks: list[str], js_warnings: list[str], vec: np.ndarray) -> bool:
    """Fill Block D [48..63]; retains limit flag vec[63]=1.0 when truncated/warned."""
    if not js_chunks:
        vec[48:63] = 0.0
        vec[63] = 1.0 if js_warnings else 0.0
        return bool(js_warnings)
    joined = "\n".join(js_chunks)
    if len(joined) > MAX_JS_ANALYSIS_BYTES:
        joined = joined[:MAX_JS_ANALYSIS_BYTES]
        limit_hit = True
    else:
        limit_hit = bool(js_warnings)
    total_chars = len(joined)
    vec[48] = math.log1p(float(total_chars))
    raw_bytes = joined.encode("utf-8", errors="ignore")
    vec[49] = float(shannon_entropy(raw_bytes)) if raw_bytes else 0.0
    if total_chars > 0:
        special = sum(1 for ch in joined if not ch.isalnum() and ch not in _WS_CHARS)
        ws = sum(1 for ch in joined if ch in _WS_CHARS)
        vec[50] = float(special) / float(total_chars)
        vec[51] = float(ws) / float(total_chars)
    else:
        vec[50] = 0.0
        vec[51] = 0.0
    for dim_idx, pat in _JS_TOKEN_RES:
        vec[dim_idx] = _cap_log1p(float(sum(1 for _ in pat.finditer(joined))))
    vec[63] = 1.0 if limit_hit else 0.0
    return limit_hit


def _stream_declared_length(obj: Any, pikepdf: Any) -> int | None:
    try:
        raw_len_obj = obj.get(pikepdf.Name.Length)
        if raw_len_obj is None:
            return None
        val = int(raw_len_obj)
        return val if val >= 0 else None
    except Exception:
        return None


def extract_pdf_decomp_features(
    data: bytes,
    *,
    pdf: Any | None = None,
    max_input_bytes: int = MAX_INPUT_BYTES,
    deadline: float | None = None,
) -> tuple[np.ndarray, str | None]:
    """Extract the 64-dim decompressed PDF feature vector with Tri-State ``NaN``."""
    vec = np.full(PDF_DECOMP_ML_FEATURE_DIM, np.nan, dtype=np.float32)

    if not data:
        return vec, "empty"
    if len(data) > max_input_bytes:
        return vec, "oversize"

    now = time.monotonic()
    eff_deadline = (
        min(deadline, now + PDF_DECOMP_ML_DEADLINE_SECONDS)
        if deadline is not None
        else now + PDF_DECOMP_ML_DEADLINE_SECONDS
    )
    if time.monotonic() >= eff_deadline:
        return vec, "deadline"

    _record_raw_byte_anomalies(data, vec)

    try:
        import pikepdf
    except Exception:
        return vec, "pikepdf_missing"

    owns_pdf = False
    if pdf is None:
        import io

        if time.monotonic() >= eff_deadline:
            return vec, "deadline"
        try:
            pdf = pikepdf.open(io.BytesIO(data))
            owns_pdf = True
        except pikepdf.PasswordError:
            return vec, "encrypted"
        except Exception:
            return vec, "parse_error"

    skip_reason: str | None = None
    block_a_incomplete = False
    block_b_incomplete = False
    block_c_incomplete = False
    block_d_incomplete = False

    def _note_skip(reason: str) -> None:
        nonlocal skip_reason
        if skip_reason is None:
            skip_reason = reason

    try:
        a_counts = [0] * 16
        act_counts: dict[int, int] = {k: 0 for k in range(30, 36)}
        uri_counters: dict[str, int] = {
            "total": 0, "http": 0, "https": 0, "ip": 0,
            "shortener": 0, "punycode": 0, "risky_tld": 0, "other": 0,
        }
        seen_uris: set[str] = set()
        decomp_bytes_total = 0
        ratios: list[float] = []
        entropies: list[float] = []
        stream_count = 0
        obj_count = 0

        for obj in pdf.objects:
            obj_count += 1
            if obj_count > MAX_OBJECTS:
                _note_skip("max_objects")
                block_a_incomplete = True
                block_b_incomplete = True
                break
            is_stream = isinstance(obj, pikepdf.Stream)
            is_dict = isinstance(obj, pikepdf.Dictionary)
            if (is_stream or (obj_count & 63) == 0) and time.monotonic() >= eff_deadline:
                _note_skip("deadline")
                block_a_incomplete = True
                block_b_incomplete = True
                block_c_incomplete = True
                block_d_incomplete = True
                break
            if not is_stream and not is_dict:
                continue

            obj_type = ""
            obj_subtype = ""
            try:
                obj_type = str(obj.get(pikepdf.Name.Type) or "")
                obj_subtype = str(obj.get(pikepdf.Name.Subtype) or "")
            except Exception:
                _note_skip("object_parse_error")
                block_a_incomplete = True

            if obj_type == "/ObjStm":
                a_counts[0] += 1
            elif obj_type == "/Font":
                a_counts[8] += 1
            elif obj_type == "/Annot":
                a_counts[9] += 1
                if obj_subtype == "/Link":
                    a_counts[10] += 1
                elif obj_subtype == "/Widget":
                    a_counts[11] += 1
            elif obj_type == "/XObject":
                if obj_subtype == "/Image":
                    a_counts[6] += 1
                elif obj_subtype == "/Form":
                    a_counts[7] += 1
            elif obj_type == "/Filespec":
                try:
                    if obj.get(pikepdf.Name.EF) is not None:
                        a_counts[15] += 1
                except Exception:
                    pass

            try:
                if obj.get(pikepdf.Name.AcroForm) is not None:
                    a_counts[12] += 1
                if obj.get(pikepdf.Name.OpenAction) is not None:
                    a_counts[13] += 1
                if obj.get(pikepdf.Name.AA) is not None:
                    a_counts[14] += 1
                if obj.get(pikepdf.Name.EmbeddedFiles) is not None:
                    a_counts[15] += 1
            except Exception:
                pass

            action_dicts: list[tuple[Any, int]] = [(obj, 0)]
            for key_name in (pikepdf.Name.A, pikepdf.Name.OpenAction):
                try:
                    child = obj.get(key_name)
                    if isinstance(child, pikepdf.Dictionary):
                        action_dicts.append((child, 1))
                except Exception:
                    pass
            try:
                aa_obj = obj.get(pikepdf.Name.AA)
                if isinstance(aa_obj, pikepdf.Dictionary):
                    if len(aa_obj) > 16:
                        _note_skip("max_aa_entries")
                        block_b_incomplete = True
                    else:
                        for _, aa_val in aa_obj.items():
                            if isinstance(aa_val, pikepdf.Dictionary):
                                action_dicts.append((aa_val, 1))
            except Exception:
                pass
            seen_local_ids: set[int] = set()
            for act_obj, act_depth in action_dicts:
                if act_depth > 2:
                    continue
                oid = id(act_obj)
                if oid in seen_local_ids:
                    continue
                seen_local_ids.add(oid)
                try:
                    act_s = str(act_obj.get(pikepdf.Name.S) or "")
                except Exception:
                    continue
                if act_s in _BLOCK_B_ACTIONS:
                    act_counts[_BLOCK_B_ACTIONS[act_s]] += 1
                if act_s == "/URI":
                    try:
                        raw_uri = act_obj.get(pikepdf.Name.URI)
                        decoded = decode_pdf_uri(raw_uri) if raw_uri is not None else None
                        if decoded and decoded not in seen_uris and len(seen_uris) < MAX_OBJECTS:
                            seen_uris.add(decoded)
                            _classify_uri_into(decoded, uri_counters)
                    except Exception:
                        pass

            if is_stream:
                flt_names = _extract_filter_names(obj, pikepdf)
                for fn in flt_names:
                    idx = _BLOCK_A_FILTERS.get(fn)
                    if idx is not None:
                        a_counts[idx] += 1
                if len(flt_names) > MAX_FILTER_DEPTH:
                    _note_skip("max_filter_depth")
                    block_b_incomplete = True
                    continue
                if stream_count >= MAX_STREAMS:
                    _note_skip("max_streams")
                    block_b_incomplete = True
                    continue
                if decomp_bytes_total >= MAX_DECOMP_BYTES_TOTAL:
                    _note_skip("max_decomp_bytes")
                    block_b_incomplete = True
                    continue
                declared_len = _stream_declared_length(obj, pikepdf)
                if declared_len is not None and declared_len > max_input_bytes:
                    _note_skip("max_decomp_bytes")
                    block_b_incomplete = True
                    continue
                stream_count += 1
                per_stream_cap = min(
                    MAX_SINGLE_STREAM_BYTES,
                    MAX_DECOMP_BYTES_TOTAL - decomp_bytes_total,
                )
                payload, warn = read_stream_bounded(
                    obj, pikepdf, max_stream_bytes=max(1, per_stream_cap)
                )
                if warn is not None and warn_is_bomb(warn):
                    _note_skip("stream_bomb")
                    block_b_incomplete = True
                    continue
                if payload is None:
                    _note_skip("stream_decode_error")
                    block_b_incomplete = True
                    continue
                try:
                    raw_len = (
                        declared_len
                        if declared_len is not None and declared_len > 0
                        else len(obj.read_raw_bytes())
                    )
                except Exception:
                    raw_len = 0
                plen = len(payload)
                if raw_len > 0 and (float(plen) / float(raw_len)) > MAX_STREAM_RATIO:
                    _note_skip("max_stream_ratio")
                    block_b_incomplete = True
                    continue
                decomp_bytes_total += plen
                ratio = float(plen) / float(max(1, raw_len))
                ratios.append(min(ratio, MAX_STREAM_RATIO))
                sample = payload if plen <= 262_144 else payload[:262_144]
                if sample:
                    entropies.append(float(shannon_entropy(sample)))
                if plen > 512_000:
                    _note_skip("max_uri_scan_bytes")
                    block_b_incomplete = True
                elif len(seen_uris) >= MAX_OBJECTS:
                    _note_skip("max_uris")
                    block_b_incomplete = True
                else:
                    for m in _URI_IN_STREAM_RE.finditer(payload):
                        u = m.group(0).decode("ascii", errors="ignore")
                        if u and u not in seen_uris:
                            if len(seen_uris) >= MAX_OBJECTS:
                                _note_skip("max_uris")
                                block_b_incomplete = True
                                break
                            seen_uris.add(u)
                            _classify_uri_into(u, uri_counters)

        # Tri-State Block A [0..15]: populate ONLY when object walk completed cleanly.
        if not block_a_incomplete:
            for i in range(16):
                vec[i] = _cap_log1p(float(a_counts[i]))

        # Tri-State Block B [16..35]: populate ONLY when ALL streams completed cleanly.
        if not block_b_incomplete:
            vec[16] = math.log1p(float(decomp_bytes_total))
            vec[17] = float(min(ratios)) if ratios else 0.0
            vec[18] = float(_median(ratios)) if ratios else 0.0
            vec[19] = float(max(ratios)) if ratios else 0.0
            vec[20] = float(sum(entropies) / len(entropies)) if entropies else 0.0
            vec[21] = float(max(entropies)) if entropies else 0.0
            vec[22] = _cap_log1p(float(uri_counters["total"]))
            vec[23] = _cap_log1p(float(uri_counters["http"]))
            vec[24] = _cap_log1p(float(uri_counters["https"]))
            vec[25] = _cap_log1p(float(uri_counters["ip"]))
            vec[26] = _cap_log1p(float(uri_counters["shortener"]))
            vec[27] = _cap_log1p(float(uri_counters["punycode"]))
            vec[28] = _cap_log1p(float(uri_counters["risky_tld"]))
            vec[29] = _cap_log1p(float(uri_counters["other"]))
            for idx in range(30, 36):
                vec[idx] = _cap_log1p(float(act_counts[idx]))

        # Tri-State Block C [36..43, 47]
        if time.monotonic() >= eff_deadline:
            _note_skip("deadline")
            block_c_incomplete = True
        else:
            try:
                pages = list(pdf.pages)
            except Exception:
                pages = []
                _note_skip("pages_error")
                block_c_incomplete = True
            n_pages = len(pages)
            if n_pages > MAX_PAGES:
                pages = pages[:MAX_PAGES]
                _note_skip("max_pages")
                block_c_incomplete = True

            text_ops_total = 0
            any_text_ops = False
            any_tr3 = False
            any_white = False
            max_widget_ratio = 0.0
            max_img_ratio = 0.0
            ops_seen = 0
            content_budget = min(MAX_DECOMP_BYTES_TOTAL, 4 * 1024 * 1024)

            for page in pages:
                if block_c_incomplete:
                    break
                if time.monotonic() >= eff_deadline:
                    _note_skip("deadline")
                    block_c_incomplete = True
                    break
                page_area = _rect_area(page.get(pikepdf.Name.MediaBox))
                if page_area > 0.0:
                    try:
                        annots = page.get(pikepdf.Name.Annots)
                        if isinstance(annots, pikepdf.Array):
                            if len(annots) > MAX_PAGE_ANNOTS:
                                _note_skip("max_page_annots")
                                block_c_incomplete = True
                                break
                            for annot in annots:
                                try:
                                    if str(annot.get(pikepdf.Name.Subtype) or "") in (
                                        "/Widget",
                                        "/Link",
                                    ):
                                        r = _rect_area(annot.get(pikepdf.Name.Rect)) / page_area
                                        if r > max_widget_ratio:
                                            max_widget_ratio = min(r, 1.0)
                                except Exception:
                                    continue
                    except Exception:
                        pass
                try:
                    res = page.get(pikepdf.Name.Resources)
                    xobjs = res.get(pikepdf.Name.XObject) if res is not None else None
                    if xobjs is not None:
                        if len(xobjs) > MAX_PAGE_XOBJS:
                            _note_skip("max_page_xobjs")
                            block_c_incomplete = True
                            break
                        for _, xo in xobjs.items():
                            try:
                                if str(xo.get(pikepdf.Name.Subtype) or "") == "/Image":
                                    w = _safe_float(xo.get(pikepdf.Name.Width)) or 0.0
                                    h = _safe_float(xo.get(pikepdf.Name.Height)) or 0.0
                                    if w > 0 and h > 0:
                                        max_img_ratio = max(
                                            max_img_ratio, min((w * h) / 1_000_000.0, 1.0)
                                        )
                            except Exception:
                                continue
                except Exception:
                    pass

                if content_budget <= 0 or ops_seen >= MAX_CONTENT_STREAM_OPS:
                    _note_skip(
                        "max_content_ops"
                        if ops_seen >= MAX_CONTENT_STREAM_OPS
                        else "max_content_bytes"
                    )
                    block_c_incomplete = True
                    break
                try:
                    contents = page.get(pikepdf.Name.Contents)
                except Exception:
                    contents = None
                if contents is None:
                    continue
                if isinstance(contents, pikepdf.Array):
                    if len(contents) > MAX_PAGE_STREAMS:
                        _note_skip("max_page_streams")
                        block_c_incomplete = True
                        break
                    streams = list(contents)
                else:
                    streams = [contents]
                for st in streams:
                    if content_budget <= 0 or ops_seen >= MAX_CONTENT_STREAM_OPS:
                        _note_skip(
                            "max_content_ops"
                            if ops_seen >= MAX_CONTENT_STREAM_OPS
                            else "max_content_bytes"
                        )
                        block_c_incomplete = True
                        break
                    if time.monotonic() >= eff_deadline:
                        _note_skip("deadline")
                        block_c_incomplete = True
                        break
                    payload, warn = read_stream_bounded(
                        st, pikepdf, max_stream_bytes=min(1024 * 1024, max(1, content_budget))
                    )
                    if warn is not None and warn_is_bomb(warn):
                        _note_skip("stream_bomb")
                        block_c_incomplete = True
                        break
                    if payload is None:
                        _note_skip("stream_decode_error")
                        block_c_incomplete = True
                        break
                    content_budget -= len(payload)
                    ops_seen += sum(1 for _ in _TOKEN_OP_RE.finditer(payload))
                    if ops_seen > MAX_CONTENT_STREAM_OPS:
                        _note_skip("max_content_ops")
                        block_c_incomplete = True
                        break
                    if has_pdf_text_ops(payload):
                        any_text_ops = True
                        text_ops_total += sum(1 for _ in PDF_TEXT_OP_RE.finditer(payload))
                    if not any_tr3 and _TR3_RE.search(payload):
                        any_tr3 = True
                    if not any_white and has_white_fill_text(payload):
                        any_white = True

            if not block_c_incomplete:
                vec[36] = _cap_log1p(float(n_pages), float(MAX_PAGES))
                vec[37] = 1.0 if any_text_ops else 0.0
                vec[38] = _cap_log1p(float(text_ops_total))
                vec[40] = float(min(max_img_ratio, 1.0))
                vec[41] = 1.0 if any_tr3 else 0.0
                vec[42] = 1.0 if any_white else 0.0
                vec[43] = float(min(max_widget_ratio, 1.0))
                if not block_a_incomplete:
                    vec[39] = float(a_counts[6]) / float(max(1, text_ops_total + 1))
                    if not block_b_incomplete:
                        has_actions = any(a_counts[idx] > 0 for idx in (13, 14)) or any(
                            act_counts[idx] > 0 for idx in range(30, 36)
                        )
                        vec[47] = 1.0 if (a_counts[8] == 0 and has_actions) else 0.0

        # Tri-State Block D [48..63]
        if time.monotonic() >= eff_deadline:
            _note_skip("deadline")
            block_d_incomplete = True
        else:
            try:
                js_chunks, js_warnings = extract_pdf_js(
                    pdf, max_stream_bytes=MAX_JS_ANALYSIS_BYTES
                )
                if time.monotonic() >= eff_deadline:
                    _note_skip("deadline")
                    block_d_incomplete = True
                else:
                    js_truncated = _fill_block_d_from_js(js_chunks, js_warnings, vec)
                    if js_truncated:
                        _note_skip("js_truncated")
                        block_d_incomplete = True
            except Exception:
                _note_skip("js_extract_error")
                block_d_incomplete = True
    finally:
        if owns_pdf and pdf is not None:
            with suppress(Exception):
                pdf.close()

    if (
        block_a_incomplete or block_b_incomplete or block_c_incomplete or block_d_incomplete
    ) and skip_reason is None:
        skip_reason = "incomplete"

    return vec, skip_reason
