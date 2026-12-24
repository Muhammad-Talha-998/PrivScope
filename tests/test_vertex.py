import unittest
from unittest.mock import patch
import httpx
from privscope.vertex import VertexClient, ProviderError

class VertexTests(unittest.IsolatedAsyncioTestCase):
    async def test_transport_and_auth(self):
        seen = []
        async def handler(request):
            seen.append(request)
            if request.url.host == "metadata.google.internal":
                self.assertEqual(request.headers["metadata-flavor"], "Google")
                return httpx.Response(200, json={"access_token":"integration-test-token", "expires_in":3600})
            self.assertEqual(request.headers["authorization"],"Bearer integration-test-token")
            self.assertTrue(request.url.path.endswith("/models/gemini-3.5-flash:generateContent"))
            return httpx.Response(200,json={"candidates":[]})
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            with patch.dict("os.environ", {"VERTEX_ACCESS_TOKEN":""}):
                vertex = VertexClient("test-project", client=http)
                self.assertEqual(await vertex.generate({"contents":[]}), {"candidates":[]})
                await vertex.generate({"contents":[]})
        self.assertEqual(len(seen),3)
    async def test_provider_retryability(self):
        async def handler(request):
            return httpx.Response(429)
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            with patch.dict("os.environ", {"VERTEX_ACCESS_TOKEN":"test-token"}):
                vertex = VertexClient("test-project", client=http)
                with self.assertRaises(ProviderError) as e:
                    await vertex.generate({})
                self.assertTrue(e.exception.retryable)
                self.assertEqual(e.exception.code,"provider_rate_limit")
    async def test_project_validation(self):
        with self.assertRaises(ValueError):
            VertexClient("evil.example/path")
