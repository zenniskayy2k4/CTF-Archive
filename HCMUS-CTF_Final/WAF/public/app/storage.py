import os
from dataclasses import dataclass
from uuid import uuid4

from werkzeug.utils import secure_filename

from db import get_connection


ALLOWED_EXTENSIONS = {".png", ".jpg", ".jpeg", ".gif"}


@dataclass(frozen=True)
class EvidenceArtifact:
    id: str
    filename: str
    content_type: str
    size: int
    path: str


class EvidenceStore:
    def __init__(self, root: str):
        self.root = root
        os.makedirs(root, exist_ok=True)

    def save_upload(self, uploaded_file) -> EvidenceArtifact:
        original = secure_filename(uploaded_file.filename or "")
        if not original:
            raise ValueError("missing filename")

        _, ext = os.path.splitext(original.lower())
        if ext not in ALLOWED_EXTENSIONS:
            raise ValueError("unsupported evidence type")

        artifact_id = str(uuid4())
        stored_name = f"{artifact_id}-{original}"
        path = os.path.join(self.root, stored_name)
        uploaded_file.save(path)
        size = os.path.getsize(path)

        artifact = EvidenceArtifact(
            id=artifact_id,
            filename=original,
            content_type=uploaded_file.mimetype or "application/octet-stream",
            size=size,
            path=path,
        )
        self.insert_artifact(artifact)
        return artifact

    def insert_artifact(self, artifact: EvidenceArtifact):
        conn = get_connection()
        conn.execute(
            """
            INSERT INTO evidence (id, filename, content_type, size, status)
            VALUES (?, ?, ?, ?, ?)
            """,
            (artifact.id, artifact.filename, artifact.content_type, artifact.size, "queued"),
        )
        conn.commit()
        conn.close()

    def list(self):
        conn = get_connection()
        rows = conn.execute(
            """
            SELECT id, filename, content_type, size, sha256, status, created_at
            FROM evidence
            ORDER BY created_at DESC
            LIMIT 50
            """
        ).fetchall()
        conn.close()
        return [self.row_to_dict(row) for row in rows]

    def get(self, artifact_id: str):
        conn = get_connection()
        row = conn.execute(
            """
            SELECT id, filename, content_type, size, sha256, status, created_at
            FROM evidence
            WHERE id = ?
            """,
            (artifact_id,),
        ).fetchone()
        conn.close()
        return self.row_to_dict(row) if row else None

    def mark_scanned(self, artifact_id: str, sha256: str):
        conn = get_connection()
        conn.execute(
            "UPDATE evidence SET sha256 = ?, status = ? WHERE id = ?",
            (sha256, "scanned", artifact_id),
        )
        conn.commit()
        conn.close()

    def mark_failed(self, artifact_id: str):
        conn = get_connection()
        conn.execute("UPDATE evidence SET status = ? WHERE id = ?", ("failed", artifact_id))
        conn.commit()
        conn.close()

    @staticmethod
    def row_to_dict(row):
        if row is None:
            return None
        return {
            "id": row[0],
            "filename": row[1],
            "content_type": row[2],
            "size": row[3],
            "sha256": row[4],
            "status": row[5],
            "created_at": row[6],
        }
