"""Provider registry + the single guarded entry point (`run_step`) every lookup/pivot goes through."""
from __future__ import annotations

import glob
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutTimeout

from ..budget import CACHE, LIMITER, RequestBudget
from .base import IntelligenceProvider
from .legacy import LEGACY_PROVIDERS
from .yaml_provider import MAX_RECIPE_BYTES, YamlProvider, validate_recipe

CONFIG_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "config", "providers")
_POOL = ThreadPoolExecutor(max_workers=8, thread_name_prefix="intel")
RATE_LIMIT_TTL = 60.0


class ProviderRegistry:
    def __init__(self, providers=(), errors=None):
        self.providers: dict = {p.name: p for p in providers}
        self.errors: dict = dict(errors or {})            # recipe file -> [problems]; those providers are NOT loaded

    def get(self, name):
        return self.providers.get(name)

    def for_type(self, typ: str, include_unsafe: bool = False):
        return [p for p in self.providers.values()
                if p.enabled() and typ in p.supports and (include_unsafe or p.pivot_safe)]

    def status(self) -> dict:
        return {"providers": [p.status() for p in self.providers.values()], "config_errors": self.errors}


def load_yaml_dir(directory: str = CONFIG_DIR):
    """Load every *.yaml recipe; invalid ones are skipped and reported (fail safe, never raise)."""
    import yaml
    providers, errors = [], {}
    for path in sorted(glob.glob(os.path.join(directory, "*.yaml"))):
        fname = os.path.basename(path)
        try:
            if os.path.getsize(path) > MAX_RECIPE_BYTES:
                errors[fname] = ["recipe file too large"]
                continue
            with open(path, encoding="utf-8") as fh:
                doc = yaml.safe_load(fh)                  # safe_load only: no object construction
            errs = validate_recipe(doc)
            if errs:
                errors[fname] = errs
                continue
            providers.append(YamlProvider(doc))
        except Exception as e:                            # malformed YAML, encoding problems, ...
            errors[fname] = [f"could not parse recipe: {type(e).__name__}"]
    return providers, errors


_REG: ProviderRegistry | None = None
_REG_LOCK = threading.Lock()


def get_registry(reload: bool = False, directory: str | None = None) -> ProviderRegistry:
    global _REG
    with _REG_LOCK:
        if _REG is None or reload or directory:
            yp, errs = load_yaml_dir(directory or CONFIG_DIR)
            reg = ProviderRegistry([c() for c in LEGACY_PROVIDERS] + yp, errs)
            if directory:
                return reg
            _REG = reg
        return _REG


def run_step(provider: IntelligenceProvider, typ: str, value: str, budget: RequestBudget,
             timeout: float | None = None, allow_unsafe: bool = False, cache=CACHE, limiter=LIMITER) -> dict:
    """One guarded provider call. status: completed | failed | skipped (always with a reason when not completed)."""
    step = {"provider": provider.name, "display": provider.display, "type": typ, "value": value,
            "status": "skipped", "reason": "", "cached": False, "result": None}
    if not provider.enabled():
        step["reason"] = "provider disabled"
        return step
    if typ not in provider.supports:
        step["reason"] = f"does not support {typ}"
        return step
    if not provider.pivot_safe and not allow_unsafe:
        step["reason"] = "submits the indicator remotely; opt-in only"
        return step
    key = ("step", provider.name, typ, value)
    hit = cache.get(key)
    if hit is not None:
        step.update(status=hit["status"], reason=hit.get("reason", ""), result=hit["result"], cached=True)
        return step
    if not provider.configured():
        step["reason"] = "not configured (API key missing)"
        return step
    if not limiter.try_acquire(provider.name, provider.rate_per_min):
        step["reason"] = "local rate limit reached"
        return step
    if not budget.take():
        step["reason"] = "request budget or time limit reached"
        return step

    wait = min(timeout or provider.timeout, provider.timeout + 2)
    fut = _POOL.submit(provider.query, typ, value)
    try:
        res = fut.result(timeout=wait)
    except FutTimeout:
        fut.cancel()
        step.update(status="failed", reason=f"timed out after {wait:.0f}s")
        return step
    except Exception as e:
        step.update(status="failed", reason=f"{type(e).__name__}")
        return step
    step["result"] = res
    err = str(res.get("error") or "")
    if res.get("skipped"):
        step["reason"] = str(res.get("detail") or res["skipped"])
    elif err:
        step.update(status="failed", reason=err[:150])
        if "429" in err or "rate limited" in err:
            step["rate_limited"] = True
            cache.set(key, {"status": "failed", "reason": err[:150] + " (backing off)", "result": res}, ttl=RATE_LIMIT_TTL)
    elif not res.get("available"):
        step["reason"] = "no data (provider not configured)"
    else:
        step["status"] = "completed"
        cache.set(key, {"status": "completed", "result": res})
    return step
