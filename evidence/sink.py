"""Evidence sink: S3-compatible object storage.

Points at MinIO locally and at Cloudflare R2 or any S3 API by changing
S3_ENDPOINT_URL, so the same code path works for both. If no endpoint is
configured or the store is unreachable, the run continues and says so.
"""
from __future__ import annotations

import json
from pathlib import Path

from core.config import Settings


class EvidenceSink:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.client = None
        self.error: str | None = None

    def connect(self) -> bool:
        if not self.settings.s3_endpoint_url:
            self.error = "S3_ENDPOINT_URL not set"
            return False
        try:
            import boto3
            from botocore.config import Config

            self.client = boto3.client(
                "s3",
                endpoint_url=self.settings.s3_endpoint_url,
                aws_access_key_id=self.settings.s3_access_key or "minioadmin",
                aws_secret_access_key=self.settings.s3_secret_key or "minioadmin",
                region_name=self.settings.s3_region,
                config=Config(signature_version="s3v4", retries={"max_attempts": 2}),
            )
            try:
                self.client.head_bucket(Bucket=self.settings.s3_bucket)
            except Exception:
                self.client.create_bucket(Bucket=self.settings.s3_bucket)
            return True
        except Exception as exc:
            self.error = f"{type(exc).__name__}: {exc}"
            self.client = None
            return False

    def upload_file(self, path: str | Path, key: str) -> dict:
        path = Path(path)
        if self.client is None:
            return {"uploaded": False, "key": key, "error": self.error}
        try:
            self.client.upload_file(str(path), self.settings.s3_bucket, key)
            return {
                "uploaded": True,
                "key": key,
                "bucket": self.settings.s3_bucket,
                "endpoint": self.settings.s3_endpoint_url,
                "bytes": path.stat().st_size,
            }
        except Exception as exc:
            return {"uploaded": False, "key": key, "error": f"{type(exc).__name__}: {exc}"}

    def upload_dir(self, directory: str | Path, prefix: str) -> dict:
        directory = Path(directory)
        results = []
        for path in sorted(directory.rglob("*")):
            if path.is_file():
                rel = path.relative_to(directory).as_posix()
                results.append(self.upload_file(path, f"{prefix}/{rel}"))
        return {"bucket": self.settings.s3_bucket, "objects": results}

    def list_objects(self, prefix: str = "") -> list[str]:
        if self.client is None:
            return []
        try:
            resp = self.client.list_objects_v2(Bucket=self.settings.s3_bucket, Prefix=prefix)
            return [o["Key"] for o in resp.get("Contents", [])]
        except Exception:
            return []


def sink_status(sink: EvidenceSink) -> dict:
    return {
        "endpoint": sink.settings.s3_endpoint_url,
        "bucket": sink.settings.s3_bucket,
        "connected": sink.client is not None,
        "error": sink.error,
    }


def dump_json(path: str | Path, obj) -> None:
    Path(path).write_text(json.dumps(obj, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
