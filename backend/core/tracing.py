"""
OpenTelemetry tracing — OTLP exporter.

When OTLP_ENDPOINT is set, traces are exported to a collector
(e.g. Jaeger, Grafana Tempo, SigNoz).  Otherwise this module is a no-op.

Usage in main.py lifespan:
    from core.tracing import init_tracing, shutdown_tracing
    init_tracing()
    ...
    await shutdown_tracing()
"""

import os
from typing import Optional

from loguru import logger

_tracer_provider: Optional[object] = None


def init_tracing(service_name: str = "pentest-backend") -> None:
    """Initialise OTLP tracing if OTLP_ENDPOINT is configured."""
    global _tracer_provider

    endpoint = os.environ.get("OTLP_ENDPOINT", "")
    if not endpoint:
        logger.info("[tracing] OTLP_ENDPOINT not set — tracing disabled")
        return

    try:
        from opentelemetry import trace
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import BatchSpanProcessor
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
        from opentelemetry.sdk.resources import SERVICE_NAME, Resource

        resource = Resource(attributes={SERVICE_NAME: service_name})
        provider = TracerProvider(resource=resource)
        exporter = OTLPSpanExporter(endpoint=endpoint)
        provider.add_span_processor(BatchSpanProcessor(exporter))
        trace.set_tracer_provider(provider)
        _tracer_provider = provider
        logger.info(f"[tracing] OTLP exporter configured → {endpoint}")
    except ImportError:
        logger.warning("[tracing] opentelemetry packages not installed — tracing disabled")
    except Exception as exc:
        logger.warning(f"[tracing] init failed: {exc}")


async def shutdown_tracing() -> None:
    """Flush pending spans and shutdown the tracer provider."""
    global _tracer_provider
    if _tracer_provider is None:
        return
    try:
        _tracer_provider.shutdown()
        _tracer_provider = None
        logger.info("[tracing] shutdown complete")
    except Exception as exc:
        logger.warning(f"[tracing] shutdown error: {exc}")
