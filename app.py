import hashlib
import json
import os
import sys
import threading
import time
from datetime import datetime
import webview
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer


def get_app_dir() -> str:
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))


def get_baseline_path() -> str:
    return os.path.join(get_app_dir(), "verify_baseline.json")


def resource_path(relative_path: str) -> str:
    base_path = getattr(sys, "_MEIPASS", get_app_dir())
    return os.path.join(base_path, relative_path)


def compute_sha256(filepath: str) -> str | None:
    try:
        sha256 = hashlib.sha256()
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(16384), b""):
                sha256.update(chunk)
        return sha256.hexdigest()
    except (OSError, PermissionError):
        return None


class VerifyEventHandler(FileSystemEventHandler):
    def __init__(self, api: "VerifyApi"):
        super().__init__()
        self.api = api

    def on_created(self, event):
        path = os.path.abspath(event.src_path)
        if event.is_directory:
            self.api.emit_event("ADDED", f"[FOLDER] {path}")
            return
        digest = compute_sha256(path)
        if digest:
            with self.api.lock:
                self.api.hashes[path] = digest
            self.api.schedule_baseline_save()
            self.api.emit_event("ADDED", f"{path} (sha256: {digest[:12]}...)")

    def on_modified(self, event):
        if event.is_directory:
            return
        path = os.path.abspath(event.src_path)
        new_digest = compute_sha256(path)
        if not new_digest:
            return
        with self.api.lock:
            old_digest = self.api.hashes.get(path)
            if old_digest and old_digest != new_digest:
                self.api.hashes[path] = new_digest
                changed_type = "MODIFIED"
            elif not old_digest:
                self.api.hashes[path] = new_digest
                changed_type = "ADDED"
            else:
                return
        self.api.schedule_baseline_save()
        self.api.emit_event(changed_type, f"{path} (sha256: {new_digest[:12]}...)")

    def on_deleted(self, event):
        path = os.path.abspath(event.src_path)
        if event.is_directory:
            folder_prefix = path.rstrip(os.sep) + os.sep
            removed_any = False
            with self.api.lock:
                keys_to_delete = [
                    k for k in self.api.hashes if k.startswith(folder_prefix)
                ]
                for k in keys_to_delete:
                    del self.api.hashes[k]
                    removed_any = True
            if removed_any:
                self.api.schedule_baseline_save()
            self.api.emit_event("DELETED", f"[FOLDER] {path}")
            return

        with self.api.lock:
            existed = path in self.api.hashes
            if existed:
                del self.api.hashes[path]
        if existed:
            self.api.schedule_baseline_save()
        self.api.emit_event("DELETED", path)


class VerifyApi:
    def __init__(self):
        self.window = None
        self.observer: Observer | None = None
        self.lock = threading.Lock()
        self.save_timer: threading.Timer | None = None
        self.default_folder = os.path.join(get_app_dir(), "test_watch")
        os.makedirs(self.default_folder, exist_ok=True)
        self.hashes: dict[str, str] = {}
        self.audit_entries: list[str] = []
        self.baseline_ready = False

    def init_background(self):
        threading.Thread(target=self._load_initial_baseline, daemon=True).start()

    def _load_initial_baseline(self):
        baseline_path = get_baseline_path()
        if os.path.exists(baseline_path):
            try:
                with open(baseline_path, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
                with self.lock:
                    self.hashes = loaded if isinstance(loaded, dict) else {}
            except (OSError, json.JSONDecodeError):
                self._scan_baseline(self.default_folder)
        else:
            self._scan_baseline(self.default_folder)
        self.baseline_ready = True
        with self.lock:
            count = len(self.hashes)
        self._eval_js(f"window.onBaselineReady && window.onBaselineReady({count})")

    def _eval_js(self, js_code: str):
        if self.window:
            try:
                self.window.evaluate_js(js_code)
            except Exception:
                pass

    def _write_baseline_now(self):
        with self.lock:
            snapshot = dict(self.hashes)
            self.save_timer = None
        try:
            with open(get_baseline_path(), "w", encoding="utf-8") as f:
                json.dump(snapshot, f, indent=2)
        except OSError:
            pass

    def schedule_baseline_save(self, delay: float = 0.4):
        with self.lock:
            if self.save_timer is not None:
                self.save_timer.cancel()
            self.save_timer = threading.Timer(delay, self._write_baseline_now)
            self.save_timer.daemon = True
            self.save_timer.start()

    def save_baseline(self):
        self._write_baseline_now()

    def get_initial_state(self):
        with self.lock:
            count = len(self.hashes)
        return {
            "folder": self.default_folder,
            "tracked": count,
            "ready": self.baseline_ready,
        }

    def browse_folder(self):
        if not self.window:
            return None
        result = self.window.create_file_dialog(webview.FOLDER_DIALOG)
        return result[0] if result else None

    def _scan_baseline(self, folder: str):
        os.makedirs(folder, exist_ok=True)
        baseline_abs = os.path.abspath(get_baseline_path())
        baseline = {}
        for root, _, files in os.walk(folder):
            for name in files:
                full_path = os.path.abspath(os.path.join(root, name))
                if full_path == baseline_abs:
                    continue
                digest = compute_sha256(full_path)
                if digest:
                    baseline[full_path] = digest
        with self.lock:
            self.hashes = baseline
        self._write_baseline_now()

    def rebuild_baseline(self, folder: str):
        self._scan_baseline(folder)
        with self.lock:
            return {"tracked": len(self.hashes)}

    def start_monitoring(self, folder: str):
        os.makedirs(folder, exist_ok=True)
        with self.lock:
            empty = len(self.hashes) == 0
        if empty:
            self._scan_baseline(folder)
        self.stop_monitoring()
        self.observer = Observer()
        self.observer.schedule(VerifyEventHandler(self), path=folder, recursive=True)
        self.observer.start()
        with self.lock:
            count = len(self.hashes)
        return {"ok": True, "folder": folder, "tracked": count}

    def stop_monitoring(self):
        if self.observer:
            self.observer.stop()
            self.observer.join(timeout=2)
            self.observer = None
        self._write_baseline_now()
        return {"ok": True}

    def emit_event(self, event_type: str, detail: str):
        ts = datetime.now().strftime("%H:%M:%S")
        with self.lock:
            self.audit_entries.append(f"[{ts}] [{event_type}] {detail}")
            tracked_count = len(self.hashes)
        payload_type = json.dumps(event_type)
        payload_detail = json.dumps(detail)
        payload_ts = json.dumps(ts)
        self._eval_js(
            f"window.pushFileEvent && window.pushFileEvent({payload_type}, {payload_detail}, {tracked_count}, {payload_ts})"
        )

    def export_audit_log(self):
        logs_dir = os.path.join(get_app_dir(), "logs")
        os.makedirs(logs_dir, exist_ok=True)
        filename = f"verify_audit_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"
        full_path = os.path.join(logs_dir, filename)
        with self.lock:
            lines = list(self.audit_entries)
        with open(full_path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + ("\n" if lines else ""))
        return full_path


if __name__ == "__main__":
    api = VerifyApi()
    window = webview.create_window(
        "VERIFY — File Integrity Monitor",
        url=resource_path(os.path.join("ui", "index.html")),
        js_api=api,
        width=920,
        height=620,
        min_size=(780, 520),
    )
    api.window = window
    webview.start(api.init_background)
    api.stop_monitoring()