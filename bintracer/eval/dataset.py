"""Multi-format function-level ELF dataset manifest loader and schema."""

from __future__ import annotations

import csv
from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Tuple


_TRUE_STRINGS = {"1", "true", "yes", "y", "vuln", "vulnerable", "positive", "pos", "bad", "tp"}
_FALSE_STRINGS = {"0", "false", "no", "n", "benign", "safe", "clean", "negative", "neg", "good"}

_BINARY_KEYS = ("binary_path", "binary", "elf", "elf_path", "file", "path")
_FUNC_KEYS = ("func", "function", "func_name", "symbol")
_FUNC_EA_KEYS = ("func_ea", "ea", "addr", "address")
_LABEL_KEYS = ("label", "vulnerable", "is_vuln", "is_vulnerable", "y", "target")
_ID_KEYS = ("sample_id", "id")
_CWE_KEYS = ("cwe", "vuln_type")
_CATEGORY_KEYS = ("category", "sink_category")
_SINK_KEYS = ("sink", "sink_name")
_SOURCE_KEYS = ("expected_source", "source")
_ARCH_KEYS = ("arch", "architecture")

_KNOWN_KEYS = set(
    _BINARY_KEYS
    + _FUNC_KEYS
    + _FUNC_EA_KEYS
    + _LABEL_KEYS
    + _ID_KEYS
    + _CWE_KEYS
    + _CATEGORY_KEYS
    + _SINK_KEYS
    + _SOURCE_KEYS
    + _ARCH_KEYS
    + ("binary_id",)
)

_SLUG_RE = re.compile(r"[^A-Za-z0-9._-]+")
_HEX_EA_RE = re.compile(r"^0x[0-9a-fA-F]+$")


def _first_present(record: Dict[str, Any], keys: Tuple[str, ...]) -> Any:
    for k in keys:
        if k in record and record[k] is not None and str(record[k]).strip() != "":
            return record[k]
    return None


def _make_binary_id(raw_rel_or_abs: str, resolved: Path) -> str:
    stem = resolved.name or "bin"
    safe = _SLUG_RE.sub("_", stem).strip("_") or "bin"
    digest = hashlib.sha1(str(resolved).encode("utf-8")).hexdigest()[:8]
    return f"{safe}_{digest}"


def parse_bool_label(val: Any) -> bool:
    """Parse flexible binary vulnerability ground-truth labels into bool."""
    if isinstance(val, bool):
        return val
    if isinstance(val, int):
        if val in (0, 1):
            return bool(val)
        raise ValueError(f"Invalid integer label: {val!r} (expected 0 or 1)")
    if isinstance(val, float):
        if val in (0.0, 1.0):
            return bool(int(val))
        raise ValueError(f"Invalid float label: {val!r} (expected 0 or 1)")
    text = str(val).strip().lower()
    if text in _TRUE_STRINGS:
        return True
    if text in _FALSE_STRINGS:
        return False
    raise ValueError(f"Unrecognized label value: {val!r}")


@dataclass
class EvalSample:
    """Single function-level labeled ELF evaluation sample."""

    sample_id: str
    binary_path: str
    binary_id: str
    func: Optional[str] = None
    func_ea: Optional[str] = None
    label: bool = False
    cwe: str = ""
    category: Optional[str] = None
    sink: Optional[str] = None
    expected_source: Optional[str] = None
    arch: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    def func_display(self) -> str:
        if self.func:
            return self.func
        meta_name = self.metadata.get("function_name")
        if meta_name and self.func_ea:
            return f"{meta_name}@{self.func_ea}"
        return self.func_ea or "<unknown>"

    def func_query_arg(self) -> Optional[str]:
        return self.func if self.func else self.func_ea

    def to_dict(self) -> Dict[str, Any]:
        return {
            "sample_id": self.sample_id,
            "binary_path": self.binary_path,
            "binary_id": self.binary_id,
            "func": self.func,
            "func_ea": self.func_ea,
            "label": self.label,
            "cwe": self.cwe,
            "category": self.category,
            "sink": self.sink,
            "expected_source": self.expected_source,
            "arch": self.arch,
            "metadata": dict(self.metadata),
        }


def _extract_cwe_string(raw: Any) -> str:
    """Normalize plain or JSON-encoded CWE lists (e.g. blade CSV) to comma-joined IDs."""
    if raw is None:
        return ""
    if isinstance(raw, list):
        ids = [
            str(item.get("id") if isinstance(item, dict) else item).strip()
            for item in raw
            if item
        ]
        return ",".join(x for x in ids if x)
    text = str(raw).strip()
    if not text or text == "[]":
        return ""
    if text.startswith("["):
        try:
            parsed = json.loads(text)
            if isinstance(parsed, list):
                return _extract_cwe_string(parsed)
        except json.JSONDecodeError:
            pass
    return text


def _is_blade_function_index_row(record: Dict[str, Any]) -> bool:
    required = ("project", "version_pair", "binary_path_old", "address_old", "label_status")
    return all(k in record for k in required)


def _blade_row_to_sample(
    record: Dict[str, Any], idx: int, base_dir: Path
) -> Optional[EvalSample]:
    status = str(record.get("label_status") or "").strip().lower()
    if status not in ("positive", "negative"):
        return None
    label = status == "positive"

    project = str(record.get("project") or "").strip()
    version_pair = str(record.get("version_pair") or "").strip()
    rel_bin = str(record.get("binary_path_old") or "").strip()
    if not project or not version_pair or not rel_bin:
        return None

    cand_open = base_dir / "data" / "open_source" / project / version_pair / rel_bin
    cand_direct = base_dir / project / version_pair / rel_bin
    resolved_bin = (cand_open if cand_open.exists() or not cand_direct.exists() else cand_direct).resolve()
    binary_id = _make_binary_id(rel_bin, resolved_bin)

    raw_ea = str(record.get("address_old") or "").strip()
    if not raw_ea:
        return None
    if _HEX_EA_RE.match(raw_ea):
        func_ea = raw_ea.lower()
    elif raw_ea.isdigit():
        func_ea = hex(int(raw_ea, 10))
    else:
        func_ea = raw_ea

    fn_meta = str(record.get("function_name") or record.get("function_name_old") or "").strip()
    opt_lvl = str(record.get("optimization_level") or "").strip()
    cwe_str = _extract_cwe_string(record.get("cwe"))
    sample_id = f"{binary_id}::{fn_meta or func_ea}@{func_ea}::{idx}"

    metadata: Dict[str, Any] = {
        "project": project,
        "version_pair": version_pair,
        "binary": str(record.get("binary") or "").strip(),
        "optimization_level": opt_lvl,
        "function_name": fn_meta,
        "function_name_old": str(record.get("function_name_old") or "").strip(),
        "source_location_old": str(record.get("source_location_old") or "").strip(),
        "cve_ids": str(record.get("cve_ids") or "").strip(),
    }

    return EvalSample(
        sample_id=sample_id,
        binary_path=str(resolved_bin),
        binary_id=binary_id,
        func=None,
        func_ea=func_ea,
        label=label,
        cwe=cwe_str,
        category=None,
        sink=None,
        expected_source=None,
        arch="",
        metadata=metadata,
    )


def _record_to_sample(
    record: Dict[str, Any], idx: int, base_dir: Path
) -> EvalSample:
    raw_bin = _first_present(record, _BINARY_KEYS)
    if raw_bin is None:
        raise ValueError(f"Record #{idx} is missing binary path field (one of {_BINARY_KEYS})")
    raw_bin_str = str(raw_bin).strip()
    bin_path_obj = Path(raw_bin_str)
    if not bin_path_obj.is_absolute():
        bin_path_obj = base_dir / bin_path_obj
    resolved_bin = bin_path_obj.resolve()

    raw_bid = record.get("binary_id")
    binary_id = (
        _SLUG_RE.sub("_", str(raw_bid).strip()).strip("_")
        if raw_bid is not None and str(raw_bid).strip()
        else _make_binary_id(raw_bin_str, resolved_bin)
    )

    raw_func = _first_present(record, _FUNC_KEYS)
    raw_ea = _first_present(record, _FUNC_EA_KEYS)

    func_name: Optional[str] = str(raw_func).strip() if raw_func is not None else None
    func_ea: Optional[str] = None
    if raw_ea is not None:
        if isinstance(raw_ea, int):
            func_ea = hex(raw_ea)
        else:
            ea_txt = str(raw_ea).strip()
            if _HEX_EA_RE.match(ea_txt):
                func_ea = ea_txt.lower()
            elif ea_txt.isdigit():
                func_ea = hex(int(ea_txt, 10))
            else:
                func_ea = ea_txt

    if func_name and _HEX_EA_RE.match(func_name):
        if func_ea is None:
            func_ea = func_name.lower()
        func_name = None

    if not func_name and not func_ea:
        raise ValueError(
            f"Record #{idx} must specify function name ({_FUNC_KEYS}) or address ({_FUNC_EA_KEYS})"
        )

    raw_label = _first_present(record, _LABEL_KEYS)
    if raw_label is None:
        raise ValueError(f"Record #{idx} is missing ground-truth label field (one of {_LABEL_KEYS})")
    label = parse_bool_label(raw_label)

    raw_cwe = _first_present(record, _CWE_KEYS)
    raw_cat = _first_present(record, _CATEGORY_KEYS)
    raw_sink = _first_present(record, _SINK_KEYS)
    raw_src = _first_present(record, _SOURCE_KEYS)
    raw_arch = _first_present(record, _ARCH_KEYS)

    func_disp = func_name or func_ea or "<unknown>"
    raw_id = _first_present(record, _ID_KEYS)
    sample_id = (
        str(raw_id).strip()
        if raw_id is not None
        else f"{binary_id}::{func_disp}::{idx}"
    )

    extra = {
        str(k): v
        for k, v in record.items()
        if k not in _KNOWN_KEYS and v is not None and v != ""
    }

    return EvalSample(
        sample_id=sample_id,
        binary_path=str(resolved_bin),
        binary_id=binary_id,
        func=func_name,
        func_ea=func_ea,
        label=label,
        cwe=_extract_cwe_string(raw_cwe),
        category=str(raw_cat).strip() if raw_cat is not None else None,
        sink=str(raw_sink).strip() if raw_sink is not None else None,
        expected_source=str(raw_src).strip() if raw_src is not None else None,
        arch=str(raw_arch).strip() if raw_arch is not None else "",
        metadata=extra,
    )


def _read_raw_records(path: Path) -> List[Dict[str, Any]]:
    suffix = path.suffix.lower()
    text = path.read_text(encoding="utf-8-sig")

    if suffix in (".jsonl", ".ndjson"):
        records: List[Dict[str, Any]] = []
        for lineno, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped:
                continue
            obj = json.loads(stripped)
            if not isinstance(obj, dict):
                raise ValueError(f"JSONL line {lineno} in {path} is not a JSON object")
            records.append(obj)
        return records

    if suffix in (".csv", ".tsv"):
        delim = "\t" if suffix == ".tsv" else ","
        with path.open("r", encoding="utf-8-sig", newline="") as fh:
            reader = csv.DictReader(fh, delimiter=delim)
            return [dict(row) for row in reader]

    if suffix == ".json":
        parsed = json.loads(text)
        if isinstance(parsed, list):
            return parsed
        if isinstance(parsed, dict):
            for key in ("samples", "items", "records"):
                if isinstance(parsed.get(key), list):
                    return parsed[key]
        raise ValueError(
            f"JSON manifest {path} must be a list or contain 'samples'/'items'/'records'"
        )

    # Fallback: try JSON first, then JSONL.
    stripped = text.strip()
    if not stripped:
        return []
    if stripped.startswith("[") or stripped.startswith("{"):
        try:
            parsed = json.loads(stripped)
            if isinstance(parsed, list):
                return parsed
            if isinstance(parsed, dict):
                for key in ("samples", "items", "records"):
                    if isinstance(parsed.get(key), list):
                        return parsed[key]
                return [parsed]
        except json.JSONDecodeError:
            pass
    records = []
    for line in stripped.splitlines():
        line = line.strip()
        if line:
            records.append(json.loads(line))
    return records


def load_dataset(
    manifest_path: str, dataset_root: Optional[str] = None
) -> List[EvalSample]:
    """Load function-level labeled ELF samples from JSON, JSONL, CSV, or TSV."""
    path = Path(manifest_path).resolve()
    if not path.exists():
        raise FileNotFoundError(f"Dataset manifest not found: {path}")
    base_dir = Path(dataset_root).resolve() if dataset_root else path.parent
    raw_records = _read_raw_records(path)
    if raw_records and _is_blade_function_index_row(raw_records[0]):
        samples: List[EvalSample] = []
        for idx, rec in enumerate(raw_records):
            sample = _blade_row_to_sample(rec, idx, base_dir)
            if sample is not None:
                samples.append(sample)
        return samples
    return [
        _record_to_sample(rec, idx, base_dir)
        for idx, rec in enumerate(raw_records)
    ]


def group_samples_by_binary(
    samples: List[EvalSample],
) -> List[Tuple[str, str, List[EvalSample]]]:
    """Group samples by `(binary_id, binary_path)` preserving first-seen order."""
    grouped: Dict[Tuple[str, str], List[EvalSample]] = {}
    for sample in samples:
        key = (sample.binary_id, sample.binary_path)
        grouped.setdefault(key, []).append(sample)
    return [(bid, bpath, items) for (bid, bpath), items in grouped.items()]
