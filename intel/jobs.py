"""In-memory background pivot jobs so the UI can poll progress instead of blocking.

Per-process by design (documented): on serverless platforms where background threads do not outlive the
request, callers should use the synchronous mode (`wait: true`).
"""
from __future__ import annotations

import secrets
import threading
import time

MAX_JOBS = 50
JOB_TTL = 1800


class Jobs:
    def __init__(self):
        self._jobs: dict = {}
        self._lock = threading.Lock()

    def _gc(self):
        now = time.time()
        for k in [k for k, j in self._jobs.items() if now - j["created"] > JOB_TTL]:
            del self._jobs[k]
        while len(self._jobs) > MAX_JOBS:
            self._jobs.pop(min(self._jobs, key=lambda k: self._jobs[k]["created"]))

    def start(self, fn) -> str:
        """fn(progress) -> payload. Runs in a daemon thread; exceptions become a failed job, never a crash."""
        jid = secrets.token_hex(6)
        job = {"id": jid, "status": "running", "steps": [], "result": None, "error": "", "created": time.time()}
        with self._lock:
            self._gc()
            self._jobs[jid] = job

        def run():
            try:
                job["result"] = fn(lambda step: job["steps"].append(_public(step)))
                job["status"] = "done"
            except Exception as e:
                job["status"], job["error"] = "failed", f"{type(e).__name__}"

        threading.Thread(target=run, daemon=True).start()
        return jid

    def get(self, jid: str):
        j = self._jobs.get(jid)
        if not j:
            return None
        return {"id": jid, "status": j["status"], "steps": list(j["steps"]), "error": j["error"], "result": j["result"]}


def _public(step: dict) -> dict:
    """Progress rows exclude raw provider payloads."""
    return {k: step.get(k) for k in ("provider", "display", "type", "value", "status", "reason", "cached", "depth")}


JOBS = Jobs()
