"""The onboarding pipeline's model pages: the page data its publish-model-page step
writes to s3://<bucket>/model-pages/<model slug>/index.json (every run of a model: its
steps' verdicts, metrics, findings and evidence, the tuned config, lifecycle events).
Read only; the portal renders it."""
import json
import time

from . import usage


class ModelPages:
    def __init__(self, s3, bucket: str, ttl: float = 60, clock=time.monotonic):
        self.bucket = usage.Bucket(s3, bucket, "model-pages/")
        self.ttl, self.clock, self._cache = ttl, clock, {}

    def index(self, slug: str) -> dict | None:
        """A model's page data, or None: no page (yet). Kept for ttl seconds."""
        hit = self._cache.get(slug)
        if hit and self.clock() - hit[0] < self.ttl:
            return hit[1]
        body = self.bucket.get(f"{slug}/index.json")
        page = json.loads(body) if body else None
        self._cache[slug] = (self.clock(), page)
        return page
