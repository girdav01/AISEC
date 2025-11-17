"""Rate limiting to prevent DoS and resource exhaustion attacks."""

import time
from typing import Dict, Optional, Tuple
from collections import defaultdict, deque
import threading
import logging

logger = logging.getLogger(__name__)


class RateLimiter:
    """
    Token bucket rate limiter for preventing DoS attacks.

    Implements:
    - Per-user rate limiting
    - Per-IP rate limiting
    - Burst handling
    - Sliding window algorithm
    """

    def __init__(
        self,
        requests_per_minute: int = 60,
        requests_per_hour: int = 1000,
        burst: int = 10,
        by_user: bool = True,
        by_ip: bool = True
    ):
        """
        Initialize rate limiter.

        Args:
            requests_per_minute: Max requests per minute
            requests_per_hour: Max requests per hour
            burst: Max burst requests
            by_user: Enable per-user limiting
            by_ip: Enable per-IP limiting
        """
        self.requests_per_minute = requests_per_minute
        self.requests_per_hour = requests_per_hour
        self.burst = burst
        self.by_user = by_user
        self.by_ip = by_ip

        # Sliding window storage
        self._user_requests: Dict[str, deque] = defaultdict(deque)
        self._ip_requests: Dict[str, deque] = defaultdict(deque)

        # Token buckets
        self._user_tokens: Dict[str, float] = defaultdict(lambda: float(burst))
        self._ip_tokens: Dict[str, float] = defaultdict(lambda: float(burst))
        self._last_update: Dict[str, float] = defaultdict(time.time)

        self._lock = threading.Lock()

    def check_limit(
        self,
        user_id: Optional[str] = None,
        ip_address: Optional[str] = None
    ) -> Tuple[bool, Optional[str]]:
        """
        Check if request is within rate limits.

        Args:
            user_id: User identifier
            ip_address: IP address

        Returns:
            Tuple of (is_allowed, reason_if_blocked)
        """
        with self._lock:
            current_time = time.time()

            # Check user rate limit
            if self.by_user and user_id:
                if not self._check_user_limit(user_id, current_time):
                    logger.warning(f"Rate limit exceeded for user: {user_id}")
                    return False, f"Rate limit exceeded for user {user_id}"

            # Check IP rate limit
            if self.by_ip and ip_address:
                if not self._check_ip_limit(ip_address, current_time):
                    logger.warning(f"Rate limit exceeded for IP: {ip_address}")
                    return False, f"Rate limit exceeded for IP {ip_address}"

            # Record request
            if user_id:
                self._user_requests[user_id].append(current_time)
            if ip_address:
                self._ip_requests[ip_address].append(current_time)

            return True, None

    def _check_user_limit(self, user_id: str, current_time: float) -> bool:
        """Check user-specific rate limit."""
        return self._check_limit(
            user_id,
            self._user_requests,
            self._user_tokens,
            current_time
        )

    def _check_ip_limit(self, ip_address: str, current_time: float) -> bool:
        """Check IP-specific rate limit."""
        return self._check_limit(
            ip_address,
            self._ip_requests,
            self._ip_tokens,
            current_time
        )

    def _check_limit(
        self,
        identifier: str,
        requests: Dict[str, deque],
        tokens: Dict[str, float],
        current_time: float
    ) -> bool:
        """Internal rate limit check using sliding window and token bucket."""

        # Clean old requests (older than 1 hour)
        window_start = current_time - 3600
        while requests[identifier] and requests[identifier][0] < window_start:
            requests[identifier].popleft()

        # Check hourly limit
        if len(requests[identifier]) >= self.requests_per_hour:
            return False

        # Check per-minute limit
        minute_window = current_time - 60
        recent_requests = sum(1 for t in requests[identifier] if t > minute_window)
        if recent_requests >= self.requests_per_minute:
            return False

        # Token bucket for burst handling
        time_passed = current_time - self._last_update.get(identifier, current_time)
        self._last_update[identifier] = current_time

        # Refill tokens
        tokens[identifier] = min(
            self.burst,
            tokens[identifier] + time_passed * (self.requests_per_minute / 60.0)
        )

        # Check if tokens available
        if tokens[identifier] < 1:
            return False

        # Consume token
        tokens[identifier] -= 1

        return True

    def reset(self, user_id: Optional[str] = None, ip_address: Optional[str] = None) -> None:
        """
        Reset rate limits for a user or IP.

        Args:
            user_id: User to reset
            ip_address: IP to reset
        """
        with self._lock:
            if user_id and user_id in self._user_requests:
                self._user_requests[user_id].clear()
                self._user_tokens[user_id] = float(self.burst)

            if ip_address and ip_address in self._ip_requests:
                self._ip_requests[ip_address].clear()
                self._ip_tokens[ip_address] = float(self.burst)

    def get_usage(self, user_id: Optional[str] = None, ip_address: Optional[str] = None) -> Dict:
        """
        Get current usage statistics.

        Args:
            user_id: User identifier
            ip_address: IP address

        Returns:
            Usage statistics
        """
        with self._lock:
            current_time = time.time()
            stats = {}

            if user_id and user_id in self._user_requests:
                requests = self._user_requests[user_id]
                minute_window = current_time - 60

                stats['user'] = {
                    'requests_last_minute': sum(1 for t in requests if t > minute_window),
                    'requests_last_hour': len(requests),
                    'tokens_available': self._user_tokens[user_id],
                    'limit_per_minute': self.requests_per_minute,
                    'limit_per_hour': self.requests_per_hour,
                }

            if ip_address and ip_address in self._ip_requests:
                requests = self._ip_requests[ip_address]
                minute_window = current_time - 60

                stats['ip'] = {
                    'requests_last_minute': sum(1 for t in requests if t > minute_window),
                    'requests_last_hour': len(requests),
                    'tokens_available': self._ip_tokens[ip_address],
                    'limit_per_minute': self.requests_per_minute,
                    'limit_per_hour': self.requests_per_hour,
                }

            return stats

    def cleanup_old_entries(self, max_age_hours: int = 24) -> None:
        """
        Clean up old rate limit entries to prevent memory growth.

        Args:
            max_age_hours: Maximum age of entries to keep
        """
        with self._lock:
            current_time = time.time()
            cutoff_time = current_time - (max_age_hours * 3600)

            # Clean user requests
            for user_id in list(self._user_requests.keys()):
                if self._user_requests[user_id] and self._user_requests[user_id][-1] < cutoff_time:
                    del self._user_requests[user_id]
                    if user_id in self._user_tokens:
                        del self._user_tokens[user_id]

            # Clean IP requests
            for ip in list(self._ip_requests.keys()):
                if self._ip_requests[ip] and self._ip_requests[ip][-1] < cutoff_time:
                    del self._ip_requests[ip]
                    if ip in self._ip_tokens:
                        del self._ip_tokens[ip]
