"""OpenTelemetry-based security tracing."""

from typing import Dict, Any, Optional
import logging
from datetime import datetime
from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor, ConsoleSpanExporter
from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter

logger = logging.getLogger(__name__)


class SecurityTracer:
    """
    Security-focused distributed tracing.

    Integrates with OpenTelemetry for comprehensive observability.
    """

    def __init__(self, service_name: str = "secureai-framework", otlp_endpoint: Optional[str] = None):
        """Initialize security tracer."""
        self.service_name = service_name

        # Setup tracer provider
        provider = TracerProvider()
        trace.set_tracer_provider(provider)

        # Setup exporters
        if otlp_endpoint:
            otlp_exporter = OTLPSpanExporter(endpoint=otlp_endpoint)
            provider.add_span_processor(BatchSpanProcessor(otlp_exporter))
        else:
            console_exporter = ConsoleSpanExporter()
            provider.add_span_processor(BatchSpanProcessor(console_exporter))

        self.tracer = trace.get_tracer(__name__)

    def trace_execution(self, operation_name: str, attributes: Optional[Dict[str, Any]] = None):
        """Create a trace span for an operation."""
        return self.tracer.start_as_current_span(
            operation_name,
            attributes=attributes or {}
        )

    def record_security_event(self, event_type: str, details: Dict[str, Any]) -> None:
        """Record a security event."""
        with self.tracer.start_as_current_span("security_event") as span:
            span.set_attribute("event.type", event_type)
            span.set_attribute("event.timestamp", datetime.utcnow().isoformat())
            for key, value in details.items():
                span.set_attribute(f"event.{key}", str(value))

        logger.info(f"Security event: {event_type} - {details}")
