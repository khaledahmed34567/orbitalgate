"""In-memory document store.

Deliberately not on disk: the same build runs on Render, where the filesystem
is ephemeral, so anything that must survive a request lives in memory or in
object storage.
"""
from __future__ import annotations

import uuid
from collections import OrderedDict


class DocumentStore:
    def __init__(self, max_docs: int = 64) -> None:
        self._docs: OrderedDict[str, dict] = OrderedDict()
        self.max_docs = max_docs

    def put(self, text: str, filename: str) -> str:
        doc_id = uuid.uuid4().hex[:16]
        self._docs[doc_id] = {"id": doc_id, "text": text, "filename": filename}
        while len(self._docs) > self.max_docs:
            self._docs.popitem(last=False)
        return doc_id

    def get(self, doc_id: str) -> dict | None:
        return self._docs.get(doc_id)

    def __len__(self) -> int:
        return len(self._docs)
