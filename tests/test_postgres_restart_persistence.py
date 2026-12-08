"""Opt-in DEV integration test; writes one synthetic item and restarts only app container."""
import os
import subprocess
import unittest
from urllib.parse import urlparse
import uuid


@unittest.skipUnless(os.environ.get("ITAVEM_ALLOW_DEV_RESTART") == "YES",
                     "set ITAVEM_ALLOW_DEV_RESTART=YES for explicit local DEV run")
class RestartPersistenceTests(unittest.IsolatedAsyncioTestCase):
    async def test_memory_is_recallable_after_app_container_restart(self):
        url = os.environ.get("ITAVEM_MCP_URL", "http://127.0.0.1:8000/mcp")
        parsed = urlparse(url)
        if parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "localhost", "::1"}:
            self.fail("restart test permits only loopback HTTP DEV URLs")
        token = os.environ.get("ITAVEM_TEST_BEARER_TOKEN")
        if not token:
            self.fail("ITAVEM_TEST_BEARER_TOKEN is required; do not put it in files or logs")
        from fastmcp import Client

        marker = "synthetic-restart-" + uuid.uuid4().hex
        async with Client(url, auth=token) as client:
            created = await client.call_tool("remember", {
                "kind": "knowledge", "title": marker,
                "content": {"synthetic_marker": marker}, "sources": [],
                "classification": "INTERNAL"})
        data = next((getattr(created, key) for key in ("data", "structured_content", "structuredContent")
                     if getattr(created, key, None) is not None), None)
        if not isinstance(data, dict) or not data.get("item_id"):
            self.fail("remember did not return an item_id in structured output")
        subprocess.run(["docker", "compose", "restart", "memory-mcp"],
                       check=True, timeout=120, stdout=subprocess.DEVNULL)
        async with Client(url, auth=token) as client:
            restored = await client.call_tool("recall", {"item_id": data["item_id"]})
        self.assertIn(marker, repr(restored))


if __name__ == "__main__":
    unittest.main(verbosity=2)
