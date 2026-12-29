import hashlib
import queue
import threading
import time
from dataclasses import dataclass
from typing import Optional


@dataclass
class StreamLease:
    artifact: object
    stream: object
    created_at: float
    expires_at: float
    sha256: Optional[str] = None
    status: str = "queued"


class EvidenceScanner:
    def __init__(self, store, stream_ttl: int = 10):
        self.store = store
        self.stream_ttl = stream_ttl
        self.leases = {}
        self.scan_queue = queue.Queue()
        self.lock = threading.Lock()
        self.started = False

    def start(self):
        if self.started:
            return
        self.started = True
        threading.Thread(target=self.worker, daemon=True).start()
        threading.Thread(target=self.reaper, daemon=True).start()

    def submit(self, artifact):
        stream = open(artifact.path, "rb")
        lease = StreamLease(
            artifact=artifact,
            stream=stream,
            created_at=time.monotonic(),
            expires_at=time.monotonic() + self.stream_ttl,
        )
        with self.lock:
            self.leases[artifact.id] = lease
        self.scan_queue.put(artifact.id)

    def status(self):
        with self.lock:
            return {
                "queued": self.scan_queue.qsize(),
                "active_streams": len(self.leases),
            }

    def get_status(self, artifact_id: str):
        with self.lock:
            lease = self.leases.get(artifact_id)
            if not lease:
                return None
            return {
                "status": lease.status,
                "sha256": lease.sha256,
                "stream_age": round(time.monotonic() - lease.created_at, 3),
            }

    def worker(self):
        while True:
            artifact_id = self.scan_queue.get()
            with self.lock:
                lease = self.leases.get(artifact_id)
            if not lease:
                self.scan_queue.task_done()
                continue

            try:
                lease.status = "scanning"
                hasher = hashlib.sha256()
                lease.stream.seek(0)
                while True:
                    chunk = lease.stream.read(8192)
                    if not chunk:
                        break
                    hasher.update(chunk)
                    time.sleep(0.02)
                lease.sha256 = hasher.hexdigest()
                lease.status = "retained"
                self.store.mark_scanned(lease.artifact.id, lease.sha256)
            except OSError:
                lease.status = "failed"
                self.store.mark_failed(lease.artifact.id)
            finally:
                try:
                    lease.stream.close()
                except OSError:
                    pass
                with self.lock:
                    self.leases.pop(artifact_id, None)
                self.scan_queue.task_done()

    def reaper(self):
        while True:
            time.sleep(1)
            now = time.monotonic()
            expired = []
            with self.lock:
                for artifact_id, lease in list(self.leases.items()):
                    if lease.expires_at <= now:
                        expired.append((artifact_id, lease))
                for artifact_id, lease in expired:
                    self.leases.pop(artifact_id, None)

            for artifact_id, lease in expired:
                try:
                    lease.stream.close()
                except OSError:
                    pass
