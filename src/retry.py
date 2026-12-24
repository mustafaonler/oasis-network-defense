#!/usr/bin/env python3
"""One retry for transient LLM provider errors, shared by the explainer and the specialist.

Only server-side and network trouble is retried (HTTP 5xx, timeouts, dropped
connections): a second try a moment later often works. Client errors (400 bad
request, 401 key, 404 model, 429 quota) are not: repeating them only adds delay.
"""
import logging
import re
import time
import threading


class GeminiHealth:
    """Process-wide outage tracking; calls already in flight may finish."""
    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self.lock = threading.Lock()
        self.until = self.failures = 0

    def available(self):
        with self.lock:
            return self.clock() >= self.until

    def generate(self, client, **kwargs):
        try:
            result = client.models.generate_content(**kwargs)
        except Exception as exc:
            with self.lock:
                if diagnostic(exc)["status"] == 429:
                    self.until = self.clock() + 60
                elif is_transient(exc):
                    self.failures += 1
                    if self.failures >= 3:
                        self.until = self.clock() + 30
            raise
        with self.lock:
            self.failures = 0
        return result


gemini = GeminiHealth()

RETRY_DELAY = 2.0   # seconds before the single retry
# Provider SDK exception names for timeouts and network errors (no HTTP status there).
TRANSIENT_NAMES = {"ServerError", "InternalServerError", "OverloadedError",
                   "APITimeoutError", "APIConnectionError", "TimeoutException",
                   "ReadTimeout", "ConnectTimeout", "ConnectError", "RemoteProtocolError"}


def is_transient(exc):
    """True for HTTP 5xx and for timeout / connection errors."""
    for attr in ("code", "status_code"):        # google-genai: code, anthropic: status_code
        status = getattr(exc, attr, None)
        if isinstance(status, int):
            return 500 <= status <= 599
    return type(exc).__name__ in TRANSIENT_NAMES


def diagnostic(exc):
    """Allowlist provider indicators only; no payloads, URLs or credentials."""
    code = next((v for v in (getattr(exc, "code", None), getattr(exc, "status_code", None))
                 if isinstance(v, int)), None)
    tags = re.findall(r"RESOURCE_EXHAUSTED|PERMISSION_DENIED|INVALID_ARGUMENT|API_KEY_INVALID|"
                      r"UNAVAILABLE|NOT_FOUND|PerDay|PerMinute|QUOTA_EXCEEDED|high demand",
                      str(exc), re.I)
    return dict(status=code, error=type(exc).__name__, indicators=sorted(set(tags)))


def log_failure(operation, exc):
    logging.getLogger(__name__).warning("LLM failed: %s %s", operation, diagnostic(exc))


def call_with_retry(fn, *args, delay=RETRY_DELAY, sleep=time.sleep):
    """Return (result, retried). A failed retry re-raises with exc.oasis_retried = True."""
    try:
        return fn(*args), False
    except Exception as exc:
        if not is_transient(exc):
            log_failure(getattr(fn, "__name__", "provider"), exc)
            raise
        code = next((v for v in (getattr(exc, "code", None), getattr(exc, "status_code", None))
                     if isinstance(v, int)), None)
        logging.getLogger(__name__).warning(
            "LLM retry: operation=%s error=%s status=%s delay=%s",
            getattr(fn, "__name__", type(fn).__name__), type(exc).__name__, code, delay)
    sleep(delay)
    try:
        return fn(*args), True
    except Exception as exc:
        log_failure(getattr(fn, "__name__", "provider"), exc)
        exc.oasis_retried = True
        raise
