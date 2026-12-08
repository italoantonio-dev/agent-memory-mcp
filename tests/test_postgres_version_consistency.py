"""Opt-in concurrent revision test against a loopback DEV MCP endpoint."""
import asyncio
import os
import unittest
from urllib.parse import urlparse


def result_data(result):
    for key in ("data", "structured_content", "structuredContent"):
        value = getattr(result, key, None)
        if value is not None:
            return value
    raise AssertionError("MCP response did not contain structured content")


@unittest.skipUnless(os.environ.get("ITAVEM_ALLOW_DEV_MUTATION_TESTS") == "YES",
                     "set ITAVEM_ALLOW_DEV_MUTATION_TESTS=YES for explicit local DEV run")
class VersionConsistencyTests(unittest.IsolatedAsyncioTestCase):
    async def test_parallel_revisions_are_serialized_and_history_is_complete(self):
        url = os.environ.get("ITAVEM_MCP_URL", "http://127.0.0.1:8000/mcp")
        parsed = urlparse(url)
        if parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "localhost", "::1"}:
            self.fail("version test permits only loopback HTTP DEV URLs")
        token = os.environ.get("ITAVEM_TEST_BEARER_TOKEN")
        item_id = os.environ.get("ITAVEM_TEST_ITEM_ID")
        if not token or not item_id:
            self.fail("ITAVEM_TEST_BEARER_TOKEN and owned ITAVEM_TEST_ITEM_ID are required")
        from fastmcp import Client

        async with Client(url, auth=token) as client:
            await asyncio.gather(
                client.call_tool("revise_memory", {"item_id": item_id,
                    "content": {"synthetic_revision": "concurrent-A"}, "reason": "DEV test A"}),
                client.call_tool("revise_memory", {"item_id": item_id,
                    "content": {"synthetic_revision": "concurrent-B"}, "reason": "DEV test B"}),
            )
            result = await client.call_tool("recall", {"item_id": item_id,
                "include_history": True})
        rows = result_data(result)
        self.assertEqual(len(rows), 1)
        history = rows[0]["history"]
        versions = [entry["version_no"] for entry in history]
        self.assertEqual(versions, list(range(1, len(versions) + 1)))
        self.assertGreaterEqual(len(versions), 3)
        self.assertTrue(all(entry["title"] for entry in history),
                        "concurrent revisions must not lose the item title")


if __name__ == "__main__":
    unittest.main(verbosity=2)
