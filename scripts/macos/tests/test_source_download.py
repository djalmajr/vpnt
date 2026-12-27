#!/usr/bin/env python3
"""Unit tests for source_download.download: retry, backoff and raise rules.

No network: every test injects `opener` and `sleep`. The final test pins the
call sites: among the five files that fetch runtime sources, only
source_download.py may mention urlopen at all.
"""
import contextlib
import http.client
import io
import sys
import unittest
import urllib.error
from pathlib import Path

MACOS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(MACOS))

from source_download import download  # noqa: E402

URL = "https://example.test/pinned-source.tar.gz"
LIMIT = 80_000_001
DATA = b"pinned source bytes"


class Response:
    def __init__(self, read_error=None):
        self.read_error = read_error
        self.read_limits = []

    def read(self, limit):
        self.read_limits.append(limit)
        if self.read_error is not None:
            raise self.read_error
        return DATA

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class Opener:
    """Scripted opener: raises the queued errors, then serves DATA."""

    def __init__(self, errors, read_error=None):
        self.errors = list(errors)
        self.read_error = read_error
        self.calls = []
        self.responses = []

    def __call__(self, url, timeout=None):
        self.calls.append((url, timeout))
        if self.errors:
            raise self.errors.pop(0)
        response = Response(read_error=self.read_error)
        self.responses.append(response)
        return response


class DownloadRetryTest(unittest.TestCase):
    def setUp(self):
        self.sleeps = []

    def sleep(self, seconds):
        self.sleeps.append(seconds)

    def test_timeout_then_success_returns_data_with_one_two_second_sleep(self):
        opener = Opener([TimeoutError("SSL handshake timed out")])
        data = download(URL, LIMIT, opener=opener, sleep=self.sleep)
        self.assertEqual(data, DATA)
        self.assertEqual(self.sleeps, [2])
        self.assertEqual(len(opener.calls), 2)

    def test_three_url_errors_then_success_sleeps_two_four_eight(self):
        opener = Opener([urllib.error.URLError("connection reset") for _ in range(3)])
        data = download(URL, LIMIT, opener=opener, sleep=self.sleep)
        self.assertEqual(data, DATA)
        self.assertEqual(self.sleeps, [2, 4, 8])
        self.assertEqual(len(opener.calls), 4)

    def test_four_timeouts_reraise_after_sleeping_two_four_eight(self):
        opener = Opener([TimeoutError("timed out") for _ in range(4)])
        with self.assertRaises(TimeoutError):
            download(URL, LIMIT, opener=opener, sleep=self.sleep)
        self.assertEqual(self.sleeps, [2, 4, 8])
        self.assertEqual(len(opener.calls), 4)

    def test_http_404_raises_at_once_and_never_sleeps(self):
        opener = Opener([urllib.error.HTTPError(URL, 404, "Not Found", {}, None)])
        with self.assertRaises(urllib.error.HTTPError) as caught:
            download(URL, LIMIT, opener=opener, sleep=self.sleep)
        self.assertEqual(caught.exception.code, 404)
        self.assertEqual(self.sleeps, [])
        self.assertEqual(len(opener.calls), 1)

    def test_http_503_and_429_retry(self):
        for code in (503, 429):
            with self.subTest(code=code):
                self.sleeps = []
                opener = Opener([urllib.error.HTTPError(URL, code, "error", {}, None)])
                data = download(URL, LIMIT, opener=opener, sleep=self.sleep)
                self.assertEqual(data, DATA)
                self.assertEqual(self.sleeps, [2])
                self.assertEqual(len(opener.calls), 2)

    def test_every_transient_class_retries_once_then_succeeds(self):
        cases = {
            "TimeoutError": TimeoutError("timed out"),
            "ConnectionResetError": ConnectionResetError("reset by peer"),
            "ConnectionRefusedError": ConnectionRefusedError("refused"),
            "IncompleteRead": http.client.IncompleteRead(b"partial"),
            "URLError": urllib.error.URLError("name resolution failed"),
            "HTTP 429": urllib.error.HTTPError(URL, 429, "error", {}, None),
            "HTTP 500": urllib.error.HTTPError(URL, 500, "error", {}, None),
            "HTTP 599": urllib.error.HTTPError(URL, 599, "error", {}, None),
        }
        for name, error in cases.items():
            with self.subTest(error=name):
                self.sleeps = []
                opener = Opener([error])
                data = download(URL, LIMIT, opener=opener, sleep=self.sleep)
                self.assertEqual(data, DATA)
                self.assertEqual(self.sleeps, [2])
                self.assertEqual(len(opener.calls), 2)

    def test_every_non_transient_http_status_raises_at_once(self):
        for code in (400, 403, 404, 499):
            with self.subTest(code=code):
                self.sleeps = []
                opener = Opener([urllib.error.HTTPError(URL, code, "error", {}, None)])
                with self.assertRaises(urllib.error.HTTPError):
                    download(URL, LIMIT, opener=opener, sleep=self.sleep)
                self.assertEqual(self.sleeps, [])
                self.assertEqual(len(opener.calls), 1)

    def test_unrelated_value_error_raises_at_once(self):
        opener = Opener([ValueError("not a network failure")])
        with self.assertRaises(ValueError):
            download(URL, LIMIT, opener=opener, sleep=self.sleep)
        self.assertEqual(self.sleeps, [])
        self.assertEqual(len(opener.calls), 1)

    def test_incomplete_read_during_read_retries(self):
        opener = Opener([], read_error=http.client.IncompleteRead(b"partial"))
        with self.assertRaises(http.client.IncompleteRead):
            download(URL, LIMIT, opener=opener, sleep=self.sleep)
        self.assertEqual(self.sleeps, [2, 4, 8])
        self.assertEqual(len(opener.calls), 4)

    def test_read_receives_the_limit_and_opener_the_timeout(self):
        opener = Opener([])
        download(URL, LIMIT, opener=opener, sleep=self.sleep)
        self.assertEqual(opener.calls, [(URL, 30)])
        self.assertEqual(opener.responses[0].read_limits, [LIMIT])

    def test_retry_line_names_attempt_url_and_error_class(self):
        error = io.StringIO()
        opener = Opener([TimeoutError("timed out")])
        with contextlib.redirect_stderr(error):
            download(URL, LIMIT, opener=opener, sleep=self.sleep)
        self.assertEqual(error.getvalue(),
                         f"download retry 1/3 for {URL}: TimeoutError\n")


class CallSiteTest(unittest.TestCase):
    FILES = ["build-runtime.py", "runtime_sources.py", "check-pfkey.py",
             "check-pinentry-consumer.py", "source_download.py"]

    def test_only_source_download_mentions_urlopen(self):
        mentions = [name for name in self.FILES
                    if "urlopen" in (MACOS / name).read_text(encoding="utf-8")]
        self.assertEqual(mentions, ["source_download.py"])


if __name__ == "__main__":
    unittest.main()
