"""Download pinned release assets into the build cache."""

from __future__ import annotations

import hashlib
import http.client
import math
import shutil
import ssl
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import TYPE_CHECKING, BinaryIO

if TYPE_CHECKING:
    from collections.abc import Callable

ATTEMPTS = 4
BACKOFF_SECONDS = 1.0
MAX_RETRY_DELAY = 30.0
RETRYABLE_HTTP_STATUS = frozenset({408, 429})
CHUNK_SIZE = 65536


def digest(path: Path) -> str:
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def _is_retryable_http(error: urllib.error.HTTPError) -> bool:
    return error.code in RETRYABLE_HTTP_STATUS or 500 <= error.code < 600


def _is_cert_verification_error(error: Exception) -> bool:
    return isinstance(error, ssl.SSLCertVerificationError) or (
        isinstance(error, urllib.error.URLError)
        and isinstance(error.reason, ssl.SSLCertVerificationError)
    )


def _retry_delay(error: Exception, attempt: int) -> float:
    default_delay = BACKOFF_SECONDS * (2 ** (attempt - 1))
    if isinstance(error, urllib.error.HTTPError):
        retry_after = error.headers.get("Retry-After")
        if retry_after is not None:
            try:
                seconds = float(retry_after)
            except ValueError:
                return default_delay
            if math.isfinite(seconds) and seconds >= 0:
                return min(seconds, MAX_RETRY_DELAY)
    return default_delay


def _download_once(url: str, destination: Path, context: ssl.SSLContext) -> None:
    with urllib.request.urlopen(url, timeout=60, context=context) as response:
        content_length = response.headers.get("Content-Length")
        received = 0
        with destination.open("wb") as output:
            while chunk := response.read(CHUNK_SIZE):
                output.write(chunk)
                received += len(chunk)
        if content_length is not None and content_length.isdigit():
            expected_bytes = int(content_length)
            if received != expected_bytes:
                raise http.client.HTTPException(
                    f"truncated download: received {received} of {expected_bytes} bytes"
                )


def _download(url: str, destination: Path, context: ssl.SSLContext) -> None:
    for attempt in range(1, ATTEMPTS + 1):
        try:
            _download_once(url, destination, context)
            return
        except urllib.error.HTTPError as error:
            if not _is_retryable_http(error) or attempt == ATTEMPTS:
                raise
            delay = _retry_delay(error, attempt)
            error.close()
            retry_error: Exception = error
        except (
            urllib.error.URLError,
            http.client.HTTPException,
            TimeoutError,
            ConnectionError,
            ssl.SSLError,
        ) as error:
            if _is_cert_verification_error(error) or attempt == ATTEMPTS:
                raise
            delay = _retry_delay(error, attempt)
            retry_error = error
        print(
            f"Retrying {url} in {delay:g}s after {retry_error} "
            f"(attempt {attempt + 1}/{ATTEMPTS})",
            file=sys.stderr,
            flush=True,
        )
        time.sleep(delay)


def pinned(
    url: str,
    expected: str,
    destination: Path,
    unpack: Callable[[BinaryIO, BinaryIO], None] = shutil.copyfileobj,
) -> Path:
    """Fetch `url` once its SHA-256 matches `expected`, then store it unpacked."""
    stamp = destination.with_name(destination.name + ".sha256")
    if destination.is_file() and stamp.is_file() and stamp.read_text() == expected:
        # Repair caches created with NamedTemporaryFile's owner-only mode.
        destination.chmod(0o644)
        return destination

    print(f"Fetching {url}", flush=True)
    context = ssl.create_default_context()
    # Managed Python uses /etc/ssl/cert.pem; Debian stores its bundle here.
    bundle = Path("/etc/ssl/certs/ca-certificates.crt")
    if ssl.get_default_verify_paths().cafile is None and bundle.is_file():
        context.load_verify_locations(bundle)

    destination.parent.mkdir(parents=True, exist_ok=True)
    # Unique staging files and atomic replacement permit concurrent invocations.
    with tempfile.TemporaryDirectory(dir=destination.parent) as staging:
        download = Path(staging) / "download"
        _download(url, download, context)
        if digest(download) != expected:
            raise ValueError(f"SHA-256 mismatch for {url}")

        unpacked = Path(staging) / "unpacked"
        with download.open("rb") as source, unpacked.open("wb") as output:
            unpack(source, output)
        # Containers may load this file as a different UID without DAC_OVERRIDE.
        unpacked.chmod(0o644)
        unpacked.replace(destination)
        stamp_staging = Path(staging) / "stamp"
        stamp_staging.write_text(expected)
        stamp_staging.replace(stamp)
    return destination
