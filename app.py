import hashlib
import json
import os
import sys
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
            for chunk in iter(lambda: f.read(8192), b""):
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
        time.sleep(0.05)
        digest = compute_sha256(path)
        if digest:
            self.api.hashes[path] = digest
            self.api.save_baseline()
            self.api.emit_event("ADDED", f"{path} (sha256: {digest[:12]}...)")

    def on_modified(self, event):
        if event.is_directory:
            return
        path = os.path.abspath(event.src_path)
        time.sleep(0.05)
        new_digest = compute_sha256(path)
        if not new_digest:
            return
        old_digest = self.api.hashes.get(path)
        if old_digest and old_digest != new_digest:
            self.api.hashes[path] = new_digest
            self.api.save_baseline()
            self.api.emit_event("MODIFIED", f"{path} (new sha256: {new_digest[:12]}...)")
        elif not old_digest:
            self.api.hashes[path] = new_digest
            self.api.save_baseline()
            self.api.emit_event("ADDED", f"{path} (sha256: {new_digest[:12]}...)")

    def on_deleted(self, event):
        path = os.path.abspath(event.src_path)
        if event.is_directory:
            self.api.emit_event("DELETED", f"[FOLDER] {path}")
            return
        if path in self.api.hashes:
            del self.api.hashes[path]
            self.api.save_baseline()
            self.api.emit_event("DELETED", path)


class VerifyApi:
    def __init__(self):
        self.window = None
        self.observer: Observer | None = None
        self.default_folder = os.path.join(get_app_dir(), "test_watch")
        os.makedirs(self.default_folder, exist_ok=True)
        self.hashes: dict[str, str] = {}
        self.audit_entries: list[str] = []
        self.load_or_build_baseline(self.default_folder)

    def save_baseline(self):
        with open(get_baseline_path(), "w", encoding="utf-8") as f:
            json.dump(self.hashes, f, indent=2)

    def load_or_build_baseline(self, folder: str):
        baseline_path = get_baseline_path()
        if os.path.exists(baseline_path):
            with open(baseline_path, "r", encoding="utf-8") as f:
                self.hashes = json.load(f)
        else:
            self.rebuild_baseline(folder)

    def get_initial_state(self):
        return {"folder": self.default_folder, "tracked": len(self.hashes)}

    def browse_folder(self):
        if not self.window:
            return None
        result = self.window.create_file_dialog(webview.FOLDER_DIALOG)
        return result[0] if result else None

    def rebuild_baseline(self, folder: str):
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
        self.hashes = baseline
        self.save_baseline()
        return {"tracked": len(self.hashes)}

    def start_monitoring(self, folder: str):
        os.makedirs(folder, exist_ok=True)
        if not self.hashes:
            self.rebuild_baseline(folder)
        self.observer = Observer()
        self.observer.schedule(VerifyEventHandler(self), path=folder, recursive=True)
        self.observer.start()
        return {"ok": True, "folder": folder, "tracked": len(self.hashes)}

    def stop_monitoring(self):
        if self.observer:
            self.observer.stop()
            self.observer.join()
            self.observer = None
        return {"ok": True}

    def emit_event(self, event_type: str, detail: str):
        ts = datetime.now().strftime("%H:%M:%S")
        self.audit_entries.append(f"[{ts}] [{event_type}] {detail}")
        if self.window:
            payload_type = json.dumps(event_type)
            payload_detail = json.dumps(detail)
            payload_ts = json.dumps(ts)
            self.window.evaluate_js(
                f"window.pushFileEvent({payload_type}, {payload_detail}, {len(self.hashes)}, {payload_ts})"
            )

    def export_audit_log(self):
        logs_dir = os.path.join(get_app_dir(), "logs")
        os.makedirs(logs_dir, exist_ok=True)
        filename = f"verify_audit_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"
        full_path = os.path.join(logs_dir, filename)
        with open(full_path, "w", encoding="utf-8") as f:
            f.write("\n".join(self.audit_entries) + "\n")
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
    webview.start()
    api.stop_monitoring()