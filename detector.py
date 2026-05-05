import time
from collections import defaultdict


class SlidingWindowDetector:
    """Tracks per-IP request rates using a sliding window counter."""

    def __init__(self, window_seconds: int = 60, max_requests: int = 100):
        self.window_seconds = window_seconds
        self.max_requests = max_requests
        self._requests: dict[str, list[float]] = defaultdict(list)

    def record(self, ip: str):
        """Record a request from the given IP."""
        now = time.time()
        self._requests[ip].append(now)

    def _prune(self, ip: str):
        """Remove timestamps outside the currrent window."""
        cutoff = time.time() - self.window_seconds
        self._requests[ip] = [t for t in self._requests[ip] if t >= cutoff]

    def get_offenders(self) -> list[str]:
        """Return list of IPs that exceed the max request threshold."""
        offenders = []
        for ip in list(self._requests.keys()):
            self._prune(ip)
            if len(self._requests[ip]) > self.max_requests:
                offenders.append(ip)
        return offenders

    def get_request_count(self, ip: str) -> int:
        """Return current request count for an IP within the window."""
        self._prune(ip)
        return len(self._requests[ip])

    def get_all_ips(self) -> list[str]:
        """Return all IPs currently being tracked."""
        return list(self._requests.keys())

    def get_total_requests_per_second(self) -> float:
        """Return the global request rate across all IPs."""
        total = 0
        for ip in list(self._requests.keys()):
            self._prune(ip)
            total += len(self._requests[ip])
        if self.window_seconds == 0:
            return 0.0
        return total / self.window_seconds
