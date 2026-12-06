"""Per-profile state as JSON files, each change under an exclusive file lock,
so the service and the operator's CLI can both write safely."""

import contextlib
import fcntl
import json
import os
import tempfile
from pathlib import Path

DEFAULTS = {
    "history_id": None,
    "processed": [],
    "retry": {},
    "withheld": [],
    "verdicts": {},
    "rules": {"text": "", "examples": []},
    "rules_history": [],
    "loops": [],
    "corrections": [],
    "filter_candidates": {},
    "owned_filters": {},
    "own_changes": {},
    "pending": {},
}
PROCESSED_KEEP = 20000
VERDICTS_KEEP = 3000


class Store:
    def __init__(self, root, profile):
        self.dir = Path(root) / profile
        self.dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.path = self.dir / "state.json"
        self.lock_path = self.dir / "state.lock"

    def _read(self):
        try:
            data = json.loads(self.path.read_text())
        except FileNotFoundError:
            data = {}
        return {**json.loads(json.dumps(DEFAULTS)), **data}

    def read(self):
        with self._locked():
            return self._read()

    @contextlib.contextmanager
    def _locked(self):
        with open(self.lock_path, "a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            yield

    @contextlib.contextmanager
    def update(self):
        """with store.update() as state: mutate state; written atomically on exit."""
        with self._locked():
            state = self._read()
            yield state
            state["processed"] = state["processed"][-PROCESSED_KEEP:]
            if len(state["verdicts"]) > VERDICTS_KEEP:
                keep = sorted(state["verdicts"].items(), key=lambda kv: kv[1].get("at", 0))[-VERDICTS_KEEP:]
                state["verdicts"] = dict(keep)
            fd, tmp = tempfile.mkstemp(dir=self.dir, prefix=".state.")
            with os.fdopen(fd, "w") as handle:
                json.dump(state, handle, ensure_ascii=False, indent=1)
            os.replace(tmp, self.path)

    def credentials_path(self):
        return self.dir / "google-token.json"

    def credentials(self):
        return json.loads(self.credentials_path().read_text())

    def save_credentials(self, data):
        fd, tmp = tempfile.mkstemp(dir=self.dir, prefix=".token.")
        with os.fdopen(fd, "w") as handle:
            json.dump(data, handle)
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.credentials_path())
