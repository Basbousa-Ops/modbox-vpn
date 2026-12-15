"""Thread-safe atomic JSON storage for ModBox VPN."""

from __future__ import annotations

import copy
import json
import os
import tempfile
import threading
from pathlib import Path
from typing import Any


class JsonStore:
    """Simple atomic JSON key-value/document store backed by data/<filename>."""

    def __init__(self, path: Path, default: Any):
        self.path = Path(path)
        self._default = copy.deepcopy(default)
        self._lock = threading.RLock()
        self._cache: Any = None
        self._cache_stat: tuple[int, int] | None = None
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if not self.path.exists():
            self.save(copy.deepcopy(self._default))

    def invalidate_cache(self) -> None:
        with self._lock:
            self._cache = None
            self._cache_stat = None

    def load(self) -> Any:
        with self._lock:
            try:
                st = self.path.stat()
            except OSError:
                self._cache = None
                self._cache_stat = None
                return copy.deepcopy(self._default)
            stat_key = (int(st.st_mtime_ns), int(st.st_size))
            if self._cache is not None and self._cache_stat == stat_key:
                return copy.deepcopy(self._cache)
            try:
                with self.path.open("r", encoding="utf-8") as f:
                    data = json.load(f)
                if isinstance(self._default, dict) and isinstance(data, dict):
                    merged = _deep_merge_defaults(self._default, data)
                else:
                    merged = data
                self._cache = copy.deepcopy(merged)
                self._cache_stat = stat_key
                return merged
            except (json.JSONDecodeError, OSError):
                self._cache = None
                self._cache_stat = None
                return copy.deepcopy(self._default)

    def save(self, data: Any) -> Any:
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(
                prefix=self.path.stem + "_",
                suffix=".tmp",
                dir=str(self.path.parent),
            )
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as tmp:
                    json.dump(data, tmp, indent=2, ensure_ascii=False)
                os.replace(tmp_name, self.path)
            except Exception:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
                raise
            try:
                st = self.path.stat()
                stat_key = (int(st.st_mtime_ns), int(st.st_size))
            except OSError:
                stat_key = None
            if isinstance(self._default, dict) and isinstance(data, dict):
                cached = _deep_merge_defaults(self._default, data)
            else:
                cached = copy.deepcopy(data)
            self._cache = copy.deepcopy(cached)
            self._cache_stat = stat_key
            return data

    def update(self, patch: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            current = self.load()
            if not isinstance(current, dict):
                raise TypeError("JsonStore.update requires a dict-backed store")
            merged = _deep_merge_patch(current, patch)
            return self.save(merged)


def _deep_merge_defaults(default: dict[str, Any], actual: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(default)
    for key, value in actual.items():
        if key in out and isinstance(out[key], dict) and isinstance(value, dict):
            out[key] = _deep_merge_defaults(out[key], value)
        else:
            out[key] = copy.deepcopy(value)
    return out


def _deep_merge_patch(base: dict[str, Any], patch: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(base)
    for key, value in patch.items():
        if key in out and isinstance(out[key], dict) and isinstance(value, dict):
            out[key] = _deep_merge_patch(out[key], value)
        else:
            out[key] = copy.deepcopy(value)
    return out
