"""Structural PDF action-graph traversal and URI link analysis.

Extracted from :mod:`malaz.pipelines.pdf_pipeline` (Spec 012, Etappe 2).
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any

from .. import config
from ..core.binary_iocs import (
    BINARY_IOC_BLOCKED_TITLE,
    BLOCKLIST_UNAVAILABLE_TITLE,
    IOC_URL,
    host_of_url,
    is_external_non_benign_http_url,
    is_namespace_host,
    split_blocked_iocs,
)
from ..core.eml_parser import classify_url
from ..core.url_view import defang_url
from ..models import CAT_CONTENT, CAT_IOC, CAT_STRUCTURE, Indicator, Severity
from .pdf_streams import (
    ACROFORM_MAX_DEPTH,
    has_pdf_inline_image,
    has_pdf_text_ops,
    make_pdf_indicator,
    read_stream_bounded,
)

# Graph walk bounds (preserve exact main values from Spec 012 Zero-Behavior-Change).
GRAPH_MAX_DEPTH = 16
GRAPH_MAX_NODES = 200_000
ACROFORM_MAX_NODES = 4_096
ACTION_NEXT_MAX_DEPTH = 4
ACTION_NEXT_MAX_NODES = 32
_MAX_PAGE_LINK_ANNOTS = 256
_AA_TRIGGER_KEYS = ("/U", "/D", "/E", "/X", "/Fo", "/Bl", "/K", "/F", "/V", "/C")
_CRITICAL_ACTION_KEYS = frozenset(
    {
        "/AcroForm",
        "/Fields",
        "/Kids",
        "/Annots",
        "/A",
        "/AA",
        "/Next",
        "/OpenAction",
        "/Names",
    }
)


def _pdf_read_error_types() -> tuple[type[BaseException], ...]:
    """Return import-safe tuple of genuine PDF/decryption read exception types."""
    try:
        import pikepdf

        return (pikepdf.PdfError, RuntimeError, ValueError, OSError)
    except Exception:
        return (RuntimeError, ValueError, OSError)


@dataclass
class _PageLinkAnnot:
    """Clickable page-1 link/widget annotation geometry + decoded URI (Spec 021a E.3)."""

    page_index: int
    rect: tuple[float, float, float, float]
    uri: str


@dataclass
class _GraphWalk:
    """Structured result of :meth:`PdfPipeline._walk_action_graph`."""

    js_values: list = field(default_factory=list)
    uri_values: list = field(default_factory=list)
    launch_hits: int = 0
    submit_form_hits: int = 0
    goto_external_hits: int = 0
    richmedia_hits: int = 0
    xfa_hits: int = 0
    open_action_hits: int = 0
    truncated: bool = False
    visited: set[tuple[int, int]] = field(default_factory=set)
    incomplete: bool = False
    page_link_annots: list[_PageLinkAnnot] = field(default_factory=list)
    read_errors: int = 0
    acroform_cycle_or_limit: bool = False


# C-speed translation table stripping C0 controls (0x00..0x1F) and DEL (0x7F).
_C0_STRIP_TABLE = str.maketrans("", "", "".join(chr(c) for c in range(0x20)) + "\x7f")


def decode_pdf_uri(raw: Any) -> str | None:
    """Decode a PDF ``/URI`` string safely (UTF-16BE/LE with or without BOM).

    Only accepts ``str``, ``bytes``, ``bytearray``, or ``pikepdf.String`` —
    never coerces PDF integers (``bytes(500_000_000)`` OOM DoS) or arrays.
    Caps raw input BEFORE decoding/scanning to bound memory and CPU.
    """
    max_chars = config.MAX_STRING_CAPTURE
    max_raw_bytes = max_chars * 4  # generous bound for UTF-16 + BOM + stripped C0s

    if isinstance(raw, str):
        decoded = raw[:max_raw_bytes]
    elif isinstance(raw, (bytes, bytearray)):
        raw_bytes = bytes(raw[:max_raw_bytes])
        decoded = ""
    else:
        try:
            import pikepdf

            if not isinstance(raw, pikepdf.String):
                return None
            raw_bytes = bytes(raw)[:max_raw_bytes]
            decoded = ""
        except Exception:
            return None

    if not isinstance(raw, str):
        if not raw_bytes:
            return None
        if raw_bytes.startswith(b"\xfe\xff"):
            body = raw_bytes[2:]
            if len(body) % 2:
                body = body[:-1]
            decoded = body.decode("utf-16-be", errors="replace")
        elif raw_bytes.startswith(b"\xff\xfe"):
            body = raw_bytes[2:]
            if len(body) % 2:
                body = body[:-1]
            decoded = body.decode("utf-16-le", errors="replace")
        elif len(raw_bytes) >= 4:
            even_len = len(raw_bytes) - (len(raw_bytes) % 2)
            sample = raw_bytes[:even_len]
            half = even_len // 2
            even_nul = sample[0::2].count(0) / half
            odd_nul = sample[1::2].count(0) / half
            if even_nul > 0.40 and odd_nul < 0.05:
                decoded = sample.decode("utf-16-be", errors="replace")
            elif odd_nul > 0.40 and even_nul < 0.05:
                decoded = sample.decode("utf-16-le", errors="replace")
            else:
                decoded = raw_bytes.decode("latin-1")
        else:
            decoded = raw_bytes.decode("latin-1")

    cleaned = decoded.translate(_C0_STRIP_TABLE).strip()
    if not cleaned:
        return None
    if len(cleaned) > max_chars:
        cleaned = cleaned[:max_chars]
    return cleaned


def _obj_identity(obj: Any) -> tuple[int, int] | None:
    """Return ``obj.objgen`` iff ``obj`` is a real indirect PDF object (never ``(0, 0)``)."""
    try:
        if getattr(obj, "is_indirect", False):
            og = obj.objgen
            if isinstance(og, tuple) and len(og) == 2 and og != (0, 0):
                return (int(og[0]), int(og[1]))
    except Exception:
        pass
    return None


def _parse_pdf_box(raw_box: Any) -> tuple[float, float, float, float] | None:
    """Normalize a 4-number PDF rectangle ``[x0, y0, x1, y1]`` (ISO 32000-1 §7.9.5)."""
    if raw_box is None:
        return None
    try:
        items = list(raw_box)
    except Exception:
        return None
    if len(items) != 4:
        return None
    coords: list[float] = []
    for item in items:
        try:
            val = float(item)
        except Exception:
            return None
        if not math.isfinite(val):
            return None
        coords.append(val)
    x0, y0, x1, y1 = coords
    return (min(x0, x1), min(y0, y1), max(x0, x1), max(y0, y1))


def _collect_annot_page_uris(
    annot: Any,
    pikepdf: Any,
    *,
    page_link_annots: list[_PageLinkAnnot],
    read_error_types: tuple[type[BaseException], ...],
    state: dict[str, Any],
) -> None:
    """Collect page-1 ``_PageLinkAnnot`` entries from ``/A``, ``/AA``, and ``/Next``.

    Strictly independent of global ``visited`` and ``seen_uri_objgens`` so a
    shared ``/A`` action dict on an earlier small annotation can never suppress
    detection of a later full-page phishing overlay (Spec 021a E.1 / E.3).
    """
    if len(page_link_annots) >= _MAX_PAGE_LINK_ANNOTS:
        return
    if not isinstance(annot, pikepdf.Dictionary):
        return
    try:
        raw_rect = annot.get("/Rect")
    except read_error_types:
        state["read_errors"] += 1
        return
    except Exception:
        return
    rect = _parse_pdf_box(raw_rect)
    if rect is None:
        return

    per_annot_seen: set[str] = set()
    active_action_objgens: set[tuple[int, int]] = set()
    active_action_py_ids: set[int] = set()
    action_nodes = [0]

    def _extract_action_uris(action_obj: Any, depth: int) -> None:
        if len(page_link_annots) >= _MAX_PAGE_LINK_ANNOTS:
            return
        if depth > ACTION_NEXT_MAX_DEPTH:
            return
        action_nodes[0] += 1
        if action_nodes[0] > ACTION_NEXT_MAX_NODES:
            return
        if isinstance(action_obj, pikepdf.Array):
            try:
                arr_items = list(action_obj)
            except read_error_types:
                state["read_errors"] += 1
                return
            except Exception:
                return
            for sub in arr_items:
                _extract_action_uris(sub, depth + 1)
            return
        if not isinstance(action_obj, pikepdf.Dictionary):
            return
        og = _obj_identity(action_obj)
        py_id = id(action_obj)
        if (og is not None and og in active_action_objgens) or py_id in active_action_py_ids:
            return
        if og is not None:
            active_action_objgens.add(og)
        active_action_py_ids.add(py_id)
        try:
            try:
                uri_raw = action_obj.get("/URI")
            except read_error_types:
                state["read_errors"] += 1
                uri_raw = None
            except Exception:
                uri_raw = None
            if uri_raw is not None and not isinstance(uri_raw, pikepdf.Dictionary):
                decoded = decode_pdf_uri(uri_raw)
                if decoded and decoded not in per_annot_seen:
                    per_annot_seen.add(decoded)
                    if len(page_link_annots) < _MAX_PAGE_LINK_ANNOTS:
                        page_link_annots.append(_PageLinkAnnot(0, rect, decoded))
            try:
                nxt = action_obj.get("/Next")
            except read_error_types:
                state["read_errors"] += 1
                nxt = None
            except Exception:
                nxt = None
            if nxt is not None:
                _extract_action_uris(nxt, depth + 1)
        finally:
            if og is not None:
                active_action_objgens.discard(og)
            active_action_py_ids.discard(py_id)

    try:
        a_obj = annot.get("/A")
    except read_error_types:
        state["read_errors"] += 1
        a_obj = None
    except Exception:
        a_obj = None
    if a_obj is not None:
        _extract_action_uris(a_obj, 0)

    try:
        aa_obj = annot.get("/AA")
    except read_error_types:
        state["read_errors"] += 1
        aa_obj = None
    except Exception:
        aa_obj = None
    if isinstance(aa_obj, pikepdf.Dictionary):
        for trig in _AA_TRIGGER_KEYS:
            try:
                t_act = aa_obj.get(trig)
            except read_error_types:
                state["read_errors"] += 1
                continue
            except Exception:
                continue
            if t_act is not None:
                _extract_action_uris(t_act, 0)


def walk_acroform_fields(
    pdf: Any,
    *,
    state: dict[str, Any],
    visited: set[tuple[int, int]],
    seen_uri_objgens: set[tuple[int, int]],
    seen_js_objgens: set[tuple[int, int]],
    uri_values: list[Any],
    js_values: list[Any],
    page_link_annots: list[_PageLinkAnnot],
    collect_uris: bool,
    collect_js: bool,
    page0_objgen: tuple[int, int] | None,
    is_single_page: bool,
) -> None:
    """Dedicated cycle-safe ``/AcroForm /Fields -> /Kids`` traversal (Spec 021a E.1).

    Runs BEFORE the general page/Root walk so large page/outline trees can never
    starve form actions. Never inserts ``/AcroForm`` itself into ``visited`` so
    ``/XFA`` remains visible to the subsequent root walk.
    """
    import pikepdf

    read_error_types = _pdf_read_error_types()
    try:
        root = pdf.Root
    except Exception:
        # Top-level pdf.Root failure belongs strictly to walk.incomplete (Mutation #30).
        return
    if not isinstance(root, pikepdf.Dictionary):
        return

    try:
        acroform = root.get("/AcroForm")
    except read_error_types:
        state["read_errors"] += 1
        return
    except Exception:
        return
    if not isinstance(acroform, pikepdf.Dictionary):
        return

    try:
        fields = acroform.get("/Fields")
    except read_error_types:
        state["read_errors"] += 1
        return
    except Exception:
        return
    if not isinstance(fields, pikepdf.Array):
        return

    active_objgens: set[tuple[int, int]] = set()
    active_py_ids: set[int] = set()
    done_objgens: set[tuple[int, int]] = set()
    acro_nodes = [0]

    def _record_uri(val: Any) -> None:
        uid = _obj_identity(val)
        if uid is not None:
            if uid in seen_uri_objgens:
                return
            seen_uri_objgens.add(uid)
        uri_values.append(val)

    def _record_js(val: Any) -> None:
        jid = _obj_identity(val)
        if jid is not None:
            if jid in seen_js_objgens:
                return
            seen_js_objgens.add(jid)
        js_values.append(val)

    def _walk_action(
        action_obj: Any,
        act_depth: int,
        act_nodes: list[int],
        active_act_og: set[tuple[int, int]],
        active_act_py: set[int],
    ) -> None:
        if act_depth > ACTION_NEXT_MAX_DEPTH:
            state["acroform_cycle_or_limit"] = True
            return
        acro_nodes[0] += 1
        act_nodes[0] += 1
        if acro_nodes[0] > ACROFORM_MAX_NODES or act_nodes[0] > ACTION_NEXT_MAX_NODES:
            state["acroform_cycle_or_limit"] = True
            return
        if isinstance(action_obj, pikepdf.Array):
            try:
                items = list(action_obj)
            except read_error_types:
                state["read_errors"] += 1
                return
            except Exception:
                return
            for item in items:
                _walk_action(item, act_depth + 1, act_nodes, active_act_og, active_act_py)
            return
        if not isinstance(action_obj, pikepdf.Dictionary):
            return
        og = _obj_identity(action_obj)
        py_id = id(action_obj)
        if (og is not None and og in active_act_og) or py_id in active_act_py:
            state["acroform_cycle_or_limit"] = True
            return
        if og is not None and og in visited:
            return
        if og is not None:
            active_act_og.add(og)
        active_act_py.add(py_id)
        try:
            try:
                keys = list(action_obj.keys())
            except read_error_types:
                state["read_errors"] += 1
                return
            except Exception:
                return
            key_names = {str(k) for k in keys}
            try:
                action_s = action_obj.get(pikepdf.Name("/S"))
            except read_error_types:
                state["read_errors"] += 1
                action_s = None
            except Exception:
                action_s = None

            if action_s == pikepdf.Name("/Launch") or "/Launch" in key_names:
                state["launch"] += 1
            if action_s == pikepdf.Name("/SubmitForm") or "/SubmitForm" in key_names:
                state["submit_form"] += 1
            if action_s in (pikepdf.Name("/GoToR"), pikepdf.Name("/GoToE")):
                state["goto_external"] += 1
            if "/RichMedia" in key_names:
                state["richmedia"] += 1

            if collect_js:
                for js_key in (pikepdf.Name.JS, pikepdf.Name.JavaScript):
                    if js_key in keys:
                        try:
                            _record_js(action_obj.get(js_key))
                        except read_error_types:
                            state["read_errors"] += 1
                        except Exception:
                            pass

            if collect_uris and pikepdf.Name.URI in keys:
                try:
                    uri_obj = action_obj.get(pikepdf.Name.URI)
                except read_error_types:
                    state["read_errors"] += 1
                    uri_values.append(None)
                except Exception:
                    uri_values.append(None)
                else:
                    if not isinstance(uri_obj, pikepdf.Dictionary):
                        _record_uri(uri_obj)

            if "/Next" in key_names:
                try:
                    nxt = action_obj.get("/Next")
                except read_error_types:
                    state["read_errors"] += 1
                    nxt = None
                except Exception:
                    nxt = None
                if nxt is not None:
                    _walk_action(nxt, act_depth + 1, act_nodes, active_act_og, active_act_py)
        finally:
            if og is not None:
                active_act_og.discard(og)
            active_act_py.discard(py_id)
        if og is not None:
            visited.add(og)

    def _walk_field(node: Any, depth: int) -> None:
        if depth > ACROFORM_MAX_DEPTH:
            state["acroform_cycle_or_limit"] = True
            return
        acro_nodes[0] += 1
        if acro_nodes[0] > ACROFORM_MAX_NODES:
            state["acroform_cycle_or_limit"] = True
            return
        if not isinstance(node, pikepdf.Dictionary):
            return

        og = _obj_identity(node)
        py_id = id(node)
        if (og is not None and og in active_objgens) or py_id in active_py_ids:
            # True back-edge cycle (A -> /Kids -> [B] -> /Kids -> [A])
            state["acroform_cycle_or_limit"] = True
            return
        if og is not None and og in done_objgens:
            # Benign DAG sharing (not a cycle)
            return

        if og is not None:
            active_objgens.add(og)
        active_py_ids.add(py_id)
        try:
            # 1. Collect page-1 widget geometry/URI independently of visited & seen_uri_objgens
            on_page0 = is_single_page
            if not on_page0 and page0_objgen is not None:
                try:
                    p_ref = node.get("/P")
                    if p_ref is not None and _obj_identity(p_ref) == page0_objgen:
                        on_page0 = True
                except Exception:
                    pass
            if on_page0:
                _collect_annot_page_uris(
                    node,
                    pikepdf,
                    page_link_annots=page_link_annots,
                    read_error_types=read_error_types,
                    state=state,
                )

            # 2. Extract /A and /AA actions (skip /Parent and /P upward pointers!)
            try:
                a_obj = node.get("/A")
            except read_error_types:
                state["read_errors"] += 1
                a_obj = None
            except Exception:
                a_obj = None
            if a_obj is not None:
                _walk_action(a_obj, 0, [0], set(), set())

            try:
                aa_obj = node.get("/AA")
            except read_error_types:
                state["read_errors"] += 1
                aa_obj = None
            except Exception:
                aa_obj = None
            if isinstance(aa_obj, pikepdf.Dictionary):
                for trig in _AA_TRIGGER_KEYS:
                    try:
                        t_act = aa_obj.get(trig)
                    except read_error_types:
                        state["read_errors"] += 1
                        continue
                    except Exception:
                        continue
                    if t_act is not None:
                        _walk_action(t_act, 0, [0], set(), set())

            # 3. Recurse into /Kids
            try:
                kids = node.get("/Kids")
            except read_error_types:
                state["read_errors"] += 1
                kids = None
            except Exception:
                kids = None
            if isinstance(kids, pikepdf.Array):
                try:
                    kid_items = list(kids)
                except read_error_types:
                    state["read_errors"] += 1
                    kid_items = []
                except Exception:
                    kid_items = []
                for kid in kid_items:
                    _walk_field(kid, depth + 1)
        finally:
            if og is not None:
                active_objgens.discard(og)
            active_py_ids.discard(py_id)

        if og is not None:
            done_objgens.add(og)
            visited.add(og)

    try:
        top_fields = list(fields)
    except read_error_types:
        state["read_errors"] += 1
        return
    except Exception:
        return
    for field_obj in top_fields:
        _walk_field(field_obj, 0)


def walk_action_graph(
    pdf,
    *,
    collect_js: bool,
    collect_uris: bool = False,
    max_depth: int = GRAPH_MAX_DEPTH,
    max_nodes: int = GRAPH_MAX_NODES,
) -> _GraphWalk:
    """Walk dictionaries/arrays reachable from the document action anchors."""
    import pikepdf

    read_error_types = _pdf_read_error_types()
    js_values: list = []
    uri_values: list = []
    page_link_annots: list[_PageLinkAnnot] = []
    seen_uri_objgens: set[tuple[int, int]] = set()
    seen_js_objgens: set[tuple[int, int]] = set()
    visited: set[tuple[int, int]] = set()
    state = {
        "nodes": 0,
        "launch": 0,
        "submit_form": 0,
        "goto_external": 0,
        "richmedia": 0,
        "xfa": 0,
        "open_action": 0,
        "truncated": False,
        "read_errors": 0,
        "acroform_cycle_or_limit": False,
    }

    def _record_uri(val: object) -> None:
        uid = _obj_identity(val)
        if uid is not None:
            if uid in seen_uri_objgens:
                return
            seen_uri_objgens.add(uid)
        uri_values.append(val)

    def _record_js(val: object) -> None:
        jid = _obj_identity(val)
        if jid is not None:
            if jid in seen_js_objgens:
                return
            seen_js_objgens.add(jid)
        js_values.append(val)

    def _walk(obj, depth: int) -> None:
        if state["truncated"]:
            return
        state["nodes"] += 1
        if depth > max_depth or state["nodes"] > max_nodes:
            state["truncated"] = True
            return
        if isinstance(obj, pikepdf.Stream):
            return
        ident = _obj_identity(obj)
        if ident is not None:
            if ident in visited:
                return
            visited.add(ident)
        if isinstance(obj, pikepdf.Array):
            try:
                items = list(obj)
            except read_error_types:
                state["read_errors"] += 1
                return
            except Exception:
                return
            for item in items:
                _walk(item, depth + 1)
            return
        if not isinstance(obj, pikepdf.Dictionary):
            return
        try:
            keys = list(obj.keys())
        except read_error_types:
            state["read_errors"] += 1
            return
        except Exception:
            return
        key_names = {str(key) for key in keys}
        is_launch = "/Launch" in key_names
        if not is_launch:
            try:
                is_launch = obj.get(pikepdf.Name("/S")) == pikepdf.Name("/Launch")
            except read_error_types:
                state["read_errors"] += 1
                is_launch = False
            except Exception:
                is_launch = False
        if is_launch:
            state["launch"] += 1
        try:
            action_s = obj.get(pikepdf.Name("/S"))
        except read_error_types:
            state["read_errors"] += 1
            action_s = None
        except Exception:
            action_s = None
        if action_s == pikepdf.Name("/SubmitForm") or "/SubmitForm" in key_names:
            state["submit_form"] += 1
        if action_s in (pikepdf.Name("/GoToR"), pikepdf.Name("/GoToE")):
            state["goto_external"] += 1
        if "/RichMedia" in key_names:
            state["richmedia"] += 1
        if "/XFA" in key_names:
            state["xfa"] += 1
        if "/OpenAction" in key_names:
            try:
                oa_val = obj.get(pikepdf.Name("/OpenAction"))
                if isinstance(oa_val, pikepdf.Dictionary):
                    state["open_action"] += 1
            except read_error_types:
                state["read_errors"] += 1
            except Exception:
                pass
        if collect_js:
            for js_key in (pikepdf.Name.JS, pikepdf.Name.JavaScript):
                if js_key in keys:
                    try:
                        _record_js(obj.get(js_key))
                    except read_error_types:
                        state["read_errors"] += 1
                    except Exception:
                        pass
        if collect_uris and pikepdf.Name.URI in keys:
            try:
                uri_obj = obj.get(pikepdf.Name.URI)
            except Exception:
                uri_values.append(None)
            else:
                if isinstance(uri_obj, pikepdf.Dictionary):
                    if pikepdf.Name.Base in uri_obj:
                        try:
                            base_val = uri_obj.get(pikepdf.Name.Base)
                        except Exception:
                            uri_values.append(None)
                        else:
                            _record_uri(base_val)
                else:
                    _record_uri(uri_obj)
        for key in keys:
            k_str = str(key)
            if k_str in ("/Parent", "/P"):
                continue
            try:
                value = obj.get(key)
            except read_error_types:
                if k_str in _CRITICAL_ACTION_KEYS:
                    state["read_errors"] += 1
                continue
            except Exception:
                continue
            _walk(value, depth + 1)

    # Top-level pages inspection (failure belongs strictly to walk.incomplete!)
    pages_list: list[Any] = []
    try:
        pages_list = list(pdf.pages)
    except Exception:
        pages_list = []

    is_single_page = len(pages_list) == 1
    page0_objgen: tuple[int, int] | None = None
    if pages_list:
        try:
            page0_objgen = _obj_identity(pages_list[0].obj)
        except Exception:
            page0_objgen = _obj_identity(pages_list[0])

    # 1. Dedicated /AcroForm /Fields -> /Kids traversal BEFORE pages/Root
    walk_acroform_fields(
        pdf,
        state=state,
        visited=visited,
        seen_uri_objgens=seen_uri_objgens,
        seen_js_objgens=seen_js_objgens,
        uri_values=uri_values,
        js_values=js_values,
        page_link_annots=page_link_annots,
        collect_uris=collect_uris,
        collect_js=collect_js,
        page0_objgen=page0_objgen,
        is_single_page=is_single_page,
    )

    # 2. Page tree (collect page-1 /Annots geometry/URI independently of visited)
    for page_idx, page in enumerate(pages_list):
        try:
            page_dict = page.obj
        except Exception:
            page_dict = page
        if page_idx == 0 and isinstance(page_dict, pikepdf.Dictionary):
            try:
                annots = page_dict.get("/Annots")
            except read_error_types:
                state["read_errors"] += 1
                annots = None
            except Exception:
                annots = None
            if isinstance(annots, pikepdf.Array):
                try:
                    annot_items = list(annots)
                except read_error_types:
                    state["read_errors"] += 1
                    annot_items = []
                except Exception:
                    annot_items = []
                for annot in annot_items[:ACROFORM_MAX_NODES]:
                    if len(page_link_annots) >= _MAX_PAGE_LINK_ANNOTS:
                        break
                    if not isinstance(annot, pikepdf.Dictionary):
                        continue
                    try:
                        subtype = str(annot.get("/Subtype") or "")
                    except Exception:
                        subtype = ""
                    if subtype in ("/Link", "/Widget"):
                        _collect_annot_page_uris(
                            annot,
                            pikepdf,
                            page_link_annots=page_link_annots,
                            read_error_types=read_error_types,
                            state=state,
                        )
        _walk(page_dict, 0)
        if state["truncated"]:
            break

    # 3. Document catalog /Root
    if not state["truncated"]:
        try:
            root = pdf.Root
        except Exception:
            root = None
        if root is not None:
            _walk(root, 0)

    graph_incomplete = bool(collect_uris and not visited and not state["truncated"])
    return _GraphWalk(
        js_values=js_values,
        uri_values=uri_values,
        launch_hits=state["launch"],
        submit_form_hits=state["submit_form"],
        goto_external_hits=state["goto_external"],
        richmedia_hits=state["richmedia"],
        xfa_hits=state["xfa"],
        open_action_hits=state["open_action"],
        truncated=bool(state["truncated"]),
        visited=visited,
        incomplete=graph_incomplete,
        page_link_annots=page_link_annots,
        read_errors=int(state["read_errors"]),
        acroform_cycle_or_limit=bool(state["acroform_cycle_or_limit"]),
    )


def build_link_indicators(uri_values: list, *, source: str = "pdf") -> list[Indicator]:
    """Decode structural PDF ``/URI`` values and check them against local blocklists."""
    cap = config.BINARY_IOC_MAX_HITS
    urls: list[str] = []
    seen: set[str] = set()
    capped = False
    raw_capped = False
    unreadable = 0

    # Hard ceiling on raw /URI decodings even when all entries are direct
    # duplicates, namespaces, or unreadable objects (prevents CPU amplification).
    max_raw_entries = max(cap * 20, 4_000)
    for idx, raw in enumerate(uri_values):
        if idx >= max_raw_entries:
            raw_capped = True
            break
        url = decode_pdf_uri(raw)
        if url is None:
            unreadable += 1
            continue
        if is_namespace_host(url):
            continue
        key = url.lower()
        if key in seen:
            continue
        if cap > 0 and len(urls) >= cap:
            capped = True
            break
        seen.add(key)
        urls.append(url)

    out: list[Indicator] = []
    if unreadable:
        out.append(
            make_pdf_indicator(source,
                "PDF_PARSE_WARN",
                f"Nicht lesbare PDF-Links (/URI) ({unreadable})",
                detail=(
                    f"{unreadable} /URI-Eintrag/-Einträge im PDF ließen sich "
                    "nicht dekodieren und wurden daher NICHT geprüft."
                ),
                severity=Severity.MEDIUM,
                category=CAT_STRUCTURE,
                weight=20,
            )
        )
    if capped or raw_capped:
        cap_reason = (
            f"Das PDF enthält mehr als {max_raw_entries} rohe /URI-Einträge."
            if raw_capped and not capped
            else f"Das PDF enthält mehr als {cap} eindeutige Links (/URI)."
        )
        out.append(
            make_pdf_indicator(source,
                "PDF_LINK_CAPPED",
                "PDF-Link-Prüfung durch Trefferdeckel begrenzt",
                detail=(
                    f"{cap_reason} Weitere Links wurden nicht geprüft — "
                    "das Ergebnis ist daher nicht vollständig."
                ),
                severity=Severity.INFO,
                category=CAT_IOC,
                weight=0,
            )
        )
    if not urls:
        return out

    hits = [(IOC_URL, url) for url in urls]
    blocked, plain, unavailable = split_blocked_iocs(hits)

    for rule_id, detail in unavailable:
        out.append(
            make_pdf_indicator(source,
                rule_id,
                BLOCKLIST_UNAVAILABLE_TITLE,
                detail=detail + " Das Ergebnis ist an dieser Stelle unvollständig.",
                severity=Severity.INFO,
                category=CAT_IOC,
                weight=0,
            )
        )

    if blocked:
        shown = ", ".join(
            f"{defang_url(url)} ({host_of_url(url) or 'Host unbekannt'})"
            for _kind, url in blocked[:10]
        )
        extra = f" (+{len(blocked) - 10} weitere)" if len(blocked) > 10 else ""
        out.append(
            make_pdf_indicator(source,
                "BINARY_IOC_BLOCKED",
                f"{BINARY_IOC_BLOCKED_TITLE} ({len(blocked)})",
                detail=(
                    "Link in der PDF-Struktur (/Annots -> /A -> /URI) steht "
                    f"auf der lokalen Blocklist: {shown}{extra}"
                ),
                severity=Severity.HIGH,
                category=CAT_IOC,
                weight=30,
            )
        )

    if plain:
        shown = ", ".join(defang_url(url) for _kind, url in plain[:10])
        extra = f" (+{len(plain) - 10} weitere)" if len(plain) > 10 else ""
        qualifier = (
            "Ein Teil der lokalen Blocklisten war nicht lesbar; dieser "
            "Hinweis ist daher nicht vollständig."
            if unavailable
            else "Kein Eintrag auf einer lokalen Blocklist — Hinweis ohne Einfluss auf die Bewertung."
        )
        out.append(
            make_pdf_indicator(source,
                "PDF_LINK",
                f"Links im PDF ({len(plain)})",
                detail=(
                    f"Strukturelle Links in der PDF-Struktur (/URI): {shown}{extra}. "
                    f"{qualifier}"
                ),
                severity=Severity.INFO,
                category=CAT_IOC,
                weight=0,
            )
        )
    return out



# --------------------------------------------------------------------------- #
# Paket E.3: Single-page full-page phishing link heuristic (Spec 021a)
# --------------------------------------------------------------------------- #

_G2_MAX_CONTENT_STREAMS = 32
_G2_MAX_CONTENT_BYTES = 256 * 1024
_G2_MAX_FORM_DEPTH = 4
_G2_MAX_FORMS = 8
_G2_MAX_FORM_BYTES = 64 * 1024


def _collect_page_resources_inherited(page_obj: Any, pikepdf: Any) -> list[Any]:
    """Collect page ``/Resources`` plus inherited ``/Parent /Resources`` (max depth 16)."""
    found: list[Any] = []
    seen_og: set[tuple[int, int]] = set()
    cur = page_obj
    for _ in range(ACROFORM_MAX_DEPTH):
        if not isinstance(cur, pikepdf.Dictionary):
            break
        og = _obj_identity(cur)
        if og is not None:
            if og in seen_og:
                break
            seen_og.add(og)
        try:
            res = cur.get(pikepdf.Name.Resources)
        except Exception:
            res = None
        if isinstance(res, pikepdf.Dictionary):
            found.append(res)
        try:
            cur = cur.get(pikepdf.Name.Parent)
        except Exception:
            break
    return found


def _page_is_pure_image_lure_no_text(page_obj: Any, pikepdf: Any) -> bool:
    """Verify strict G2 preconditions: >=1 Image XObject, readable text-free Contents & Forms."""
    resources_list = _collect_page_resources_inherited(page_obj, pikepdf)
    if not resources_list:
        return False

    has_image_xobj = False
    form_queue: list[tuple[Any, int]] = []
    for res in resources_list:
        try:
            xobjs = res.get(pikepdf.Name.XObject)
        except Exception:
            continue
        if not isinstance(xobjs, pikepdf.Dictionary):
            continue
        for k in list(xobjs.keys()):
            try:
                xo = xobjs[k]
            except Exception:
                return False
            if not isinstance(xo, pikepdf.Stream):
                continue
            try:
                subtype = str(xo.get(pikepdf.Name.Subtype) or "")
            except Exception:
                continue
            if subtype == "/Image":
                has_image_xobj = True
            elif subtype == "/Form":
                form_queue.append((xo, 0))

    if not has_image_xobj:
        return False

    # Check page /Contents: 1..32 streams, all readable, cumulative <= 256 KiB, 0 text ops
    try:
        contents = page_obj.get(pikepdf.Name.Contents)
    except Exception:
        return False
    if isinstance(contents, pikepdf.Stream):
        streams = [contents]
    elif isinstance(contents, pikepdf.Array):
        try:
            streams = list(contents)
        except Exception:
            return False
    else:
        return False

    if not (1 <= len(streams) <= _G2_MAX_CONTENT_STREAMS):
        return False

    total_content_bytes = 0
    for st in streams:
        if not isinstance(st, pikepdf.Stream):
            return False
        rem = _G2_MAX_CONTENT_BYTES - total_content_bytes
        if rem <= 0:
            return False
        raw, err = read_stream_bounded(st, pikepdf, max_stream_bytes=rem)
        if err is not None or raw is None:
            return False
        total_content_bytes += len(raw)
        if total_content_bytes > _G2_MAX_CONTENT_BYTES:
            return False
        if has_pdf_text_ops(raw):
            return False

    # Form-XObject Anti-FP-Guard (nested up to depth 4, global max 8 forms, <= 64 KiB each)
    forms_checked = [0]
    active_form_og: set[tuple[int, int]] = set()
    active_form_py: set[int] = set()

    def _check_form(form_stream: Any, depth: int) -> bool:
        if depth > _G2_MAX_FORM_DEPTH:
            return False
        forms_checked[0] += 1
        if forms_checked[0] > _G2_MAX_FORMS:
            return False
        og = _obj_identity(form_stream)
        py_id = id(form_stream)
        if (og is not None and og in active_form_og) or py_id in active_form_py:
            return False
        if og is not None:
            active_form_og.add(og)
        active_form_py.add(py_id)
        try:
            raw, err = read_stream_bounded(
                form_stream, pikepdf, max_stream_bytes=_G2_MAX_FORM_BYTES
            )
            if err is not None or raw is None:
                return False
            if has_pdf_text_ops(raw):
                return False
            try:
                f_res = form_stream.get(pikepdf.Name.Resources)
            except Exception:
                f_res = None
            if isinstance(f_res, pikepdf.Dictionary):
                try:
                    sub_xobjs = f_res.get(pikepdf.Name.XObject)
                except Exception:
                    return False
                if isinstance(sub_xobjs, pikepdf.Dictionary):
                    for sk in list(sub_xobjs.keys()):
                        try:
                            sxo = sub_xobjs[sk]
                        except Exception:
                            return False
                        if not isinstance(sxo, pikepdf.Stream):
                            continue
                        try:
                            st_name = str(sxo.get(pikepdf.Name.Subtype) or "")
                        except Exception:
                            continue
                        if st_name == "/Form" and not _check_form(sxo, depth + 1):
                            return False
            return True
        finally:
            if og is not None:
                active_form_og.discard(og)
            active_form_py.discard(py_id)

    return all(_check_form(form_stream, depth) for form_stream, depth in form_queue)


def detect_fullpage_phishing_link(
    pdf: Any,
    page_link_annots: list[_PageLinkAnnot],
    *,
    source: str = "pdf",
) -> Indicator | None:
    """Detect single-page full-page/image-lure phishing links (Spec 021a E.3)."""
    if not page_link_annots:
        return None
    import pikepdf

    try:
        pages = list(pdf.pages)
    except Exception:
        return None
    if len(pages) != 1:
        return None

    page = pages[0]
    try:
        page_obj = page.obj
    except Exception:
        page_obj = page

    # Visible page area = intersection(MediaBox, CropBox) with fallback to MediaBox
    try:
        mbox = _parse_pdf_box(page.mediabox)
    except Exception:
        mbox = None
    if mbox is None:
        return None
    try:
        cbox = _parse_pdf_box(page.cropbox)
    except Exception:
        cbox = None
    if cbox is not None:
        px0 = max(mbox[0], cbox[0])
        py0 = max(mbox[1], cbox[1])
        px1 = min(mbox[2], cbox[2])
        py1 = min(mbox[3], cbox[3])
        if px1 <= px0 or py1 <= py0:
            px0, py0, px1, py1 = mbox
    else:
        px0, py0, px1, py1 = mbox

    page_area = (px1 - px0) * (py1 - py0)
    if page_area <= 0.0:
        return None

    best_hit: tuple[float, str, list[str]] | None = None
    for annot in page_link_annots:
        if annot.page_index != 0:
            continue
        url = annot.uri
        if not is_external_non_benign_http_url(url):
            continue
        lf = classify_url(url, canonicalize=True)
        if lf is None or not lf.host:
            continue
        norm_host_url = f"https://[{lf.host}]" if ":" in lf.host else f"https://{lf.host}"
        if not is_external_non_benign_http_url(norm_host_url):
            continue
        reasons: list[str] = []
        if lf.is_ip_literal:
            reasons.append("IP-Literal")
        if lf.is_shortener:
            reasons.append("URL-Shortener")
        if lf.is_punycode:
            reasons.append("Punycode/IDN")
        if lf.risky_tld:
            reasons.append("Risiko-TLD")
        if lf.has_credentials:
            reasons.append("Userinfo/@")
        if not reasons:
            continue

        rx0, ry0, rx1, ry1 = annot.rect
        ix0 = max(px0, rx0)
        iy0 = max(py0, ry0)
        ix1 = min(px1, rx1)
        iy1 = min(py1, ry1)
        cov = (max(0.0, ix1 - ix0) * max(0.0, iy1 - iy0)) / page_area
        if best_hit is None or cov > best_hit[0]:
            best_hit = (cov, url, reasons)

    if best_hit is None:
        return None

    coverage, best_url, reasons = best_hit
    mode = ""
    if coverage >= 0.45:
        mode = "Vollbild-Overlay"
    elif coverage >= 0.10 and _page_is_pure_image_lure_no_text(page_obj, pikepdf):
        mode = "Bild-Köderseite ohne Text"
    else:
        return None

    coverage_pct = coverage * 100.0
    return make_pdf_indicator(
        source,
        "PDF_FULLPAGE_PHISHING_LINK",
        "Vollbild-Phishing-Link in einseitigem PDF",
        detail=(
            "Einseitiges PDF enthält eine großflächige klickbare "
            f"Verknüpfung/Widget-Fläche ({coverage_pct:.0f} % der Seite, {mode}) "
            f"auf verdächtiges Ziel ({defang_url(best_url)}; Merkmale: {', '.join(reasons)})."
        ),
        severity=Severity.MEDIUM,
        category=CAT_IOC,
        weight=25,
    )


# --------------------------------------------------------------------------- #
# Spec 023 (Paket C): Textless image-lure PDF with external link
# --------------------------------------------------------------------------- #

_LURE_MIN_IMAGE_AREA = 40_000  # e.g. >= 200x200 px; ignores 1x1 trackers / tiny icons
_LURE_MAX_PAGES = 2
_LURE_MAX_FORMS = 16


def _extract_external_lure_targets(walk: _GraphWalk) -> list[str]:
    """Return unique external non-namespace URIs from ``walk.uri_values``."""
    urls: list[str] = []
    seen: set[str] = set()
    for raw in walk.uri_values[:4_000]:
        url = decode_pdf_uri(raw)
        if not url:
            continue
        low = url.lower()
        is_ext = is_external_non_benign_http_url(url) or (
            low.startswith(("ftp://", "smb://", "file://")) and not is_namespace_host(url)
        )
        if not is_ext:
            continue
        if low not in seen:
            seen.add(low)
            urls.append(url)
    return urls


def _check_pages_image_lure_no_text(pages: list[Any], pikepdf: Any) -> bool | None:
    """Return True iff pages have a large/inline image AND zero rendered text ops.

    Tri-state return:
      - ``True``: >= 1 large ``/Image`` XObject (Width*Height >= 40,000) or inline
        image (``BI..ID..EI``) AND every readable page/form content stream has 0
        text-showing operators.
      - ``False``: rendered text was found OR no large/inline image is present.
      - ``None``: unreadable/encrypted/capped stream or cyclic/deep form graph
        (fail-safe: caller must NEVER fire the lure heuristic).
    """
    has_large_image = False
    total_streams = 0
    total_content_bytes = 0
    forms_checked = [0]
    active_form_og: set[tuple[int, int]] = set()
    active_form_py: set[int] = set()

    def _inspect_xobject_dict(
        res_dict: Any, depth: int, form_queue: list[tuple[Any, int]]
    ) -> bool | None:
        nonlocal has_large_image
        try:
            xobjs = res_dict.get(pikepdf.Name.XObject)
        except Exception:
            return None
        if not isinstance(xobjs, pikepdf.Dictionary):
            return True
        try:
            keys = list(xobjs.keys())
        except Exception:
            return None
        for k in keys:
            try:
                xo = xobjs[k]
            except Exception:
                return None
            if not isinstance(xo, pikepdf.Stream):
                continue
            try:
                subtype = str(xo.get(pikepdf.Name.Subtype) or "")
            except Exception:
                continue
            if subtype == "/Image":
                if not has_large_image:
                    try:
                        w = int(xo.get(pikepdf.Name.Width) or 0)
                        h = int(xo.get(pikepdf.Name.Height) or 0)
                        if w > 0 and h > 0 and (w * h) >= _LURE_MIN_IMAGE_AREA:
                            has_large_image = True
                    except Exception:
                        pass
            elif subtype == "/Form":
                form_queue.append((xo, depth))
        return True

    def _check_form(form_stream: Any, depth: int) -> bool | None:
        """Return True if text-free, False if text found, None on error/cap/cycle."""
        nonlocal has_large_image
        if depth > _G2_MAX_FORM_DEPTH:
            return None
        forms_checked[0] += 1
        if forms_checked[0] > _LURE_MAX_FORMS:
            return None
        og = _obj_identity(form_stream)
        py_id = id(form_stream)
        if (og is not None and og in active_form_og) or py_id in active_form_py:
            return None
        if og is not None:
            active_form_og.add(og)
        active_form_py.add(py_id)
        try:
            raw, err = read_stream_bounded(
                form_stream, pikepdf, max_stream_bytes=_G2_MAX_FORM_BYTES
            )
            if err is not None or raw is None:
                return None
            if has_pdf_text_ops(raw):
                return False
            if not has_large_image and has_pdf_inline_image(raw):
                has_large_image = True
            try:
                f_res = form_stream.get(pikepdf.Name.Resources)
            except Exception:
                return None
            if isinstance(f_res, pikepdf.Dictionary):
                sub_forms: list[tuple[Any, int]] = []
                if _inspect_xobject_dict(f_res, depth + 1, sub_forms) is None:
                    return None
                for sub_f, sub_d in sub_forms:
                    sub_res = _check_form(sub_f, sub_d)
                    if sub_res is not True:
                        return sub_res
            return True
        finally:
            if og is not None:
                active_form_og.discard(og)
            active_form_py.discard(py_id)

    for page in pages:
        try:
            page_obj = page.obj
        except Exception:
            page_obj = page

        form_queue: list[tuple[Any, int]] = []
        for res in _collect_page_resources_inherited(page_obj, pikepdf):
            if _inspect_xobject_dict(res, 0, form_queue) is None:
                return None

        try:
            contents = page_obj.get(pikepdf.Name.Contents)
        except Exception:
            return None
        if isinstance(contents, pikepdf.Stream):
            streams = [contents]
        elif isinstance(contents, pikepdf.Array):
            try:
                streams = list(contents)
            except Exception:
                return None
        else:
            return None
        if not streams:
            return None

        for st in streams:
            total_streams += 1
            if total_streams > _G2_MAX_CONTENT_STREAMS:
                return None
            if not isinstance(st, pikepdf.Stream):
                return None
            rem = _G2_MAX_CONTENT_BYTES - total_content_bytes
            if rem <= 0:
                return None
            raw, err = read_stream_bounded(st, pikepdf, max_stream_bytes=rem)
            if err is not None or raw is None:
                return None
            total_content_bytes += len(raw)
            if total_content_bytes > _G2_MAX_CONTENT_BYTES:
                return None
            if has_pdf_text_ops(raw):
                return False
            if not has_large_image and has_pdf_inline_image(raw):
                has_large_image = True

        for form_stream, depth in form_queue:
            form_res = _check_form(form_stream, depth)
            if form_res is not True:
                return form_res

    if total_streams == 0:
        return None
    return has_large_image


def detect_lure_image_link(
    pdf: Any,
    walk: _GraphWalk,
    *,
    source: str = "pdf",
) -> Indicator | None:
    """Detect 1-2 page textless image-lure PDFs with an external link/action (Spec 023).

    Callers MUST invoke this only when :func:`detect_fullpage_phishing_link`
    did not fire (mutually exclusive). Returns ``None`` on encrypted PDFs,
    parse/decode failures, >2 pages, rendered text (including inside ``/Form``
    XObjects), absence of a large/inline image, or absence of external targets.
    """
    if getattr(pdf, "is_encrypted", False):
        return None
    import pikepdf

    try:
        pages = list(pdf.pages)
    except Exception:
        return None
    if not (1 <= len(pages) <= _LURE_MAX_PAGES):
        return None

    external_uris = _extract_external_lure_targets(walk)
    external_actions = walk.launch_hits + walk.goto_external_hits + walk.submit_form_hits
    if len(external_uris) + external_actions < 1:
        return None

    lure_state = _check_pages_image_lure_no_text(pages, pikepdf)
    if lure_state is not True:
        return None

    target_note = (
        f"Ziel: {defang_url(external_uris[0])}"
        if external_uris
        else "externe Aktion (/Launch, /GoToR oder /SubmitForm)"
    )
    return make_pdf_indicator(
        source,
        "PDF_LURE_IMAGE_LINK",
        "Textloses Bild-PDF mit externem Link",
        detail=(
            f"Kurz-PDF ({len(pages)} Seite(n)) besteht ohne sichtbare Text-Operatoren "
            f"aus einem grossen Bild-Koeder mit externem Klickziel ({target_note})."
        ),
        severity=Severity.MEDIUM,
        category=CAT_CONTENT,
        weight=25,
    )
