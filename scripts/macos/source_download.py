"""Fetch pinned runtime sources, retrying transient network failures.

One network blip must not cost a full macOS CI round: transient failures
retry with bounded doubling backoff (2, 4, 8 seconds for four attempts).
Size and digest checks stay at each call site, so a digest mismatch is
never retried here.
"""
import http.client
import sys
import time
import urllib.error
from urllib.request import urlopen


def download(url, limit, *, attempts=4, opener=urlopen, sleep=time.sleep):
    """Return at most `limit` bytes read from `url` through `opener`.

    Retries TimeoutError, ConnectionError, http.client.IncompleteRead,
    URLError that is not an HTTPError, and HTTPError 429 or 5xx. HTTPError
    4xx other than 429 and every other exception raise immediately. After
    the last attempt the last error is re-raised.
    """
    for attempt in range(1, attempts + 1):
        try:
            with opener(url, timeout=30) as response:
                return response.read(limit)
        except Exception as error:
            if attempt >= attempts or not _transient(error):
                raise
            print(f"download retry {attempt}/{attempts - 1} for {url}: {type(error).__name__}",
                  file=sys.stderr)
            sleep(2 ** attempt)


def _transient(error):
    if isinstance(error, urllib.error.HTTPError):
        return error.code == 429 or error.code >= 500
    return isinstance(error, (TimeoutError, ConnectionError,
                              http.client.IncompleteRead, urllib.error.URLError))
