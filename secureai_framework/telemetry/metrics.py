"""Prometheus-based security metrics."""

from prometheus_client import Counter, Histogram, Gauge, CollectorRegistry
import logging

logger = logging.getLogger(__name__)


class SecurityMetrics:
    """
    Security metrics using Prometheus.

    Tracks security events, violations, and performance.
    """

    def __init__(self, registry: Optional[CollectorRegistry] = None):
        """Initialize security metrics."""
        self.registry = registry or CollectorRegistry()

        # Security event counters
        self.security_violations = Counter(
            'secureai_security_violations_total',
            'Total number of security violations detected',
            ['violation_type'],
            registry=self.registry
        )

        self.requests_total = Counter(
            'secureai_requests_total',
            'Total number of requests processed',
            ['agent_name', 'status'],
            registry=self.registry
        )

        # Performance metrics
        self.request_duration = Histogram(
            'secureai_request_duration_seconds',
            'Request processing duration',
            ['agent_name'],
            registry=self.registry
        )

        # Active agents
        self.active_agents = Gauge(
            'secureai_active_agents',
            'Number of active agents',
            registry=self.registry
        )

    def record_violation(self, violation_type: str) -> None:
        """Record a security violation."""
        self.security_violations.labels(violation_type=violation_type).inc()

    def record_request(self, agent_name: str, status: str, duration: float) -> None:
        """Record a request."""
        self.requests_total.labels(agent_name=agent_name, status=status).inc()
        self.request_duration.labels(agent_name=agent_name).observe(duration)
