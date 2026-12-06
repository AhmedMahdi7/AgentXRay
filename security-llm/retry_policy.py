
"""Bounded retry policy for AgentXRay's internal Security LLM."""

import math
import re


MAX_ATTEMPTS = 3
MAX_RETRY_DELAY = 30
DEFAULT_RETRY_DELAY = 5
REQUEST_TIMEOUT = 60


def is_daily_quota_error(error):
    """Detect daily quota exhaustion in provider errors."""
    message = str(error).lower()

    daily_markers = (
        "perday",
        "per_day",
        "per day",
        "daily quota",
        "daily limit",
        "daily request",
        "requests/day",
        "requests per day",
    )

    return any(marker in message for marker in daily_markers)


def is_retryable_error(error):
    """Identify temporary errors that may recover after a retry."""
    if is_daily_quota_error(error):
        return False

    message = str(error).lower()

    if isinstance(error, (TimeoutError, ConnectionError)):
        return True

    transient_markers = (
        "resource_exhausted",
        "unavailable",
        "rate limit",
        "too many requests",
        "timeout",
        "timed out",
        "connection reset",
        "connection refused",
        "temporarily unavailable",
        "attempt_timeout",
    )

    if any(marker in message for marker in transient_markers):
        return True

    return bool(
        re.search(r"\b(?:429|500|502|503|504)\b", message)
    )


def extract_retry_delay(error):
    """Extract a provider-suggested retry delay in seconds."""
    message = str(error)

    patterns = (
        r"retry\s+in\s+(\d+(?:\.\d+)?)\s*s",
        r"retry[_\s-]*delay['\"]?\s*[:=]\s*['\"]?(\d+(?:\.\d+)?)\s*s",
        r"retry[_\s-]*after['\"]?\s*[:=]\s*['\"]?(\d+(?:\.\d+)?)",
    )

    delays = []

    for pattern in patterns:
        for match in re.finditer(pattern, message, re.IGNORECASE):
            delays.append(float(match.group(1)))

    return max(delays) if delays else None


def get_retry_delay(error, attempt, max_attempts=MAX_ATTEMPTS):
    """
    Return a bounded retry delay, or None when retrying must stop.

    attempt is the number of attempts already performed.
    """
    if attempt >= max_attempts:
        return None

    if not is_retryable_error(error):
        return None

    provider_delay = extract_retry_delay(error)

    if provider_delay is not None:
        if not math.isfinite(provider_delay):
            return None

        delay = max(1, math.ceil(provider_delay))
    else:
        delay = DEFAULT_RETRY_DELAY * max(1, attempt)

    if delay > MAX_RETRY_DELAY:
        return None

    return delay
