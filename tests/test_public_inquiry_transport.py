from __future__ import annotations

import time
import unittest
import urllib.error
from unittest.mock import patch

from kiwi_catalog.discovery.fetcher import FetchError, FetchResult, ProfileFetcher, SignedA2ATimeout
from kiwi_catalog.discovery.trust import TrustPolicy


class PublicInquiryTransportTest(unittest.TestCase):
    def test_forwards_exact_body_and_only_signed_headers_via_pinned_no_redirect_transport(self) -> None:
        fetcher = ProfileFetcher(TrustPolicy.defaults())
        body = b'{ "jsonrpc": "2.0", "method": "SendMessage" }'
        headers = {"content-type": "application/json", "content-digest": "sha-256=:abc:",
                   "signature": "sig1=:abc:", "signature-input": 'sig1=("@method")'}
        result = FetchResult(url="https://shop.example/a2a", status_code=200, body="{}")
        with patch("kiwi_catalog.discovery.fetcher._resolve_and_validate", return_value="8.8.8.8"), \
             patch.object(fetcher, "_make_request", return_value=result) as send:
            self.assertIs(fetcher.post_signed_a2a("https://shop.example/a2a?sharecode=secret", body, headers), result)
        self.assertEqual(send.call_args.kwargs["data"], body)
        self.assertEqual(send.call_args.kwargs["signed_headers"], headers)
        self.assertEqual(send.call_args.kwargs["redirect_limit"], 0)

    def test_signed_timeout_is_shared_across_dns_and_request_and_classified(self) -> None:
        fetcher = ProfileFetcher(TrustPolicy.defaults(), timeout=24.0)
        headers = {"content-type": "application/json", "content-digest": "x",
                   "signature": "x", "signature-input": "x"}

        def expired(*args, **kwargs):
            try:
                raise urllib.error.URLError(TimeoutError())
            except urllib.error.URLError as error:
                raise FetchError("upstream details") from error

        started = time.monotonic()
        with patch("kiwi_catalog.discovery.fetcher._resolve_and_validate", return_value="8.8.8.8") as resolve, \
             patch.object(fetcher, "_make_request", side_effect=expired) as send:
            with self.assertRaises(SignedA2ATimeout):
                fetcher.post_signed_a2a("https://shop.example/a2a", b"{}", headers, timeout=24.0)
        self.assertEqual(send.call_args.kwargs["timeout"], 24.0)
        deadline = resolve.call_args.kwargs["deadline"]
        self.assertEqual(send.call_args.kwargs["deadline"], deadline)
        self.assertGreaterEqual(deadline, started + 24.0)
        self.assertLessEqual(deadline, time.monotonic() + 24.0)

    def test_rejects_unsigned_credentials_and_header_injection(self) -> None:
        fetcher = ProfileFetcher(TrustPolicy.defaults())
        headers = {"content-type": "application/json", "content-digest": "x",
                   "signature": "x", "signature-input": "x"}
        for bad in ({**headers, "authorization": "private"}, {**headers, "signature": "x\r\ny"},
                    {k: v for k, v in headers.items() if k != "signature"}):
            with self.subTest(bad=bad), self.assertRaises(FetchError):
                fetcher.post_signed_a2a("https://shop.example/a2a", b"{}", bad)


if __name__ == "__main__":
    unittest.main()
