"""Persistent last-used form values.

Every successful form submit writes its values here; every form opens with the
saved values pre-loaded. Change a field and the next open shows the change.
File is 0600 because it can contain tokens.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

_CACHE: dict | None = None


def path() -> Path:
    root = os.environ.get("XDG_CONFIG_HOME")
    base = Path(root) if root else Path.home() / ".config"
    return base / "mtool" / "settings.json"


def _load() -> dict:
    global _CACHE
    if _CACHE is not None:
        return _CACHE
    try:
        _CACHE = json.loads(path().read_text())
    except Exception:
        _CACHE = {}
    if not isinstance(_CACHE, dict):
        _CACHE = {}
    return _CACHE


def _save(data: dict) -> None:
    global _CACHE
    _CACHE = data
    p = path()
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2, sort_keys=True))
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        tmp.replace(p)
        try:
            os.chmod(p, 0o600)
        except OSError:
            pass
    except Exception:
        pass  # a read-only home must not break the tool


def key(group: str, cmd: str) -> str:
    return f"{group}:{cmd}"


def form_values(group: str, cmd: str) -> dict[str, Any]:
    forms = _load().get("forms") or {}
    vals = forms.get(key(group, cmd)) or {}
    return vals if isinstance(vals, dict) else {}


def save_form(group: str, cmd: str, values: dict[str, Any]) -> None:
    data = dict(_load())
    forms = dict(data.get("forms") or {})
    forms[key(group, cmd)] = values
    data["forms"] = forms
    _save(data)


def clear(group: str | None = None, cmd: str | None = None) -> None:
    data = dict(_load())
    if group is None:
        data.pop("forms", None)
    else:
        forms = dict(data.get("forms") or {})
        forms.pop(key(group, cmd or ""), None)
        data["forms"] = forms
    _save(data)


def dump() -> str:
    return json.dumps(_load(), indent=2, sort_keys=True)
