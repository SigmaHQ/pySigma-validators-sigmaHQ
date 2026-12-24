import http.client
import json
import warnings
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, Dict, Optional, cast
from urllib.error import URLError
from urllib.request import urlopen

import diskcache_community as diskcache

_DEFAULT_CACHE_DIR = Path.home() / ".cache" / "pysigma" / "sigmahq"


class _JSONDisk(diskcache.Disk):
    def store(self, value, read, key=None):
        try:
            data = json.dumps(value, ensure_ascii=False).encode("utf-8")
            return len(data), 1, None, data
        except (TypeError, ValueError):
            return super().store(value, read, key=key)

    def fetch(self, mode, filename, value, expire):
        if mode == 1:
            return json.loads(value.decode("utf-8"))
        return super().fetch(mode, filename, value, expire)


class SigmahqDataLoader(ABC):
    _default_url: str
    _cache_prefix: str
    _attr_prefix: str

    def __init__(self) -> None:
        self._cache: Optional[diskcache.Cache] = None
        self._custom_url: Optional[str] = None
        self._custom_cache_dir: Optional[Path] = None

    def _get_cache(self) -> diskcache.Cache:
        if self._cache is None:
            cache_dir = (
                self._custom_cache_dir if self._custom_cache_dir is not None else _DEFAULT_CACHE_DIR
            )
            cache_dir.mkdir(parents=True, exist_ok=True)
            self._cache = diskcache.Cache(str(cache_dir), disk=_JSONDisk)
        return self._cache

    def _fetch_text(self, url: str) -> str:
        """Fetch a remote or local URL and return its content as text.

        http:// is accepted but warns, since the data drives validation
        decisions and must not be tampered with in transit.
        """
        try:
            if not url.startswith(("http://", "https://")):
                path = Path(url)
                if not path.is_file():
                    raise FileNotFoundError(f"Data file not found: {url}")
                return path.read_text(encoding="utf-8")

            if url.startswith("http://"):
                warnings.warn(
                    f"Unencrypted HTTP URL used for data loading: {url}. "
                    "Prefer HTTPS to avoid tampered validation data.",
                    stacklevel=3,
                )
            # noqa: S310 - http/https are the only accepted schemes; URLs come from
            # trusted application configuration (set_url), not untrusted input.
            with urlopen(url, timeout=30) as response:  # noqa: S310
                return response.read().decode("utf-8")
        except (URLError, OSError, http.client.HTTPException) as e:
            raise RuntimeError(f"Failed to load data: {e}") from e

    @abstractmethod
    def _parse(self, content: Any) -> Dict[str, Any]: ...

    def _load_content(self, url: str) -> Any:
        """Return the raw content to parse. Override for a non-JSON document."""
        return json.loads(self._fetch_text(url))

    def _load_cached(self) -> Dict[str, Any]:
        cache = self._get_cache()
        cache_key = f"{self._cache_prefix}_{self._custom_url or 'default'}"

        cached_data = cache.get(cache_key)
        if cached_data is not None:
            return cast(Dict[str, Any], cached_data)

        url = self._custom_url if self._custom_url is not None else self._default_url
        try:
            result = self._parse(self._load_content(url))
        except (json.JSONDecodeError, UnicodeDecodeError) as e:
            raise RuntimeError(f"Failed to load data: {e}") from e

        cache.set(cache_key, result)
        return result

    def get_attr(self, name: str, module_name: str = "") -> Any:
        if name.startswith(self._attr_prefix):
            data = self._load_cached()
            if name in data:
                return data[name]
        raise AttributeError(f"module '{module_name or __name__}' has no attribute '{name}'")

    def clear_cache(self) -> None:
        cache = self._get_cache()
        cache.clear()

    def set_url(self, url: str) -> None:
        if not url:
            raise ValueError("url must be a non-empty string")
        self._custom_url = url
        self.clear_cache()
        self._cache = None

    def set_cache_dir(self, cache_dir: str) -> None:
        if not cache_dir:
            raise ValueError("cache_dir must be a non-empty string")
        self._custom_cache_dir = Path(cache_dir)
        if self._cache is not None:
            self._cache.close()
            self._cache = None


def make_module_api(loader_cls: type) -> dict:
    loader = loader_cls()
    return {
        "__getattr__": lambda name: loader.get_attr(name, loader_cls.__module__),
        "clear_cache": loader.clear_cache,
        "set_url": loader.set_url,
        "set_cache_dir": loader.set_cache_dir,
    }
