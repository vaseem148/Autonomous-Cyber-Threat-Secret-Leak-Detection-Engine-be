"""Prometheus metrics, exposed at /metrics."""

from prometheus_client import Counter, Gauge, Histogram

HTTP_REQUESTS = Counter(
    "kashif_http_requests_total", "HTTP requests", ["method", "route", "status"]
)
HTTP_LATENCY = Histogram(
    "kashif_http_request_duration_seconds",
    "HTTP request latency",
    ["method", "route"],
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5),
)
EVENTS = Counter("kashif_events_total", "Tracking events by type and outcome", ["type", "result"])
BATCH_LATENCY = Histogram(
    "kashif_batch_seconds",
    "Time to turn a batch of events into credited revenue",
    buckets=(0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5),
)
ORDERS_SCORED = Counter("kashif_orders_scored_total", "Orders whose credit was computed")
SYNCS = Counter(
    "kashif_spend_syncs_total", "Ad spend syncs by connector and outcome", ["kind", "result"]
)
AI_CALLS = Counter("kashif_ai_calls_total", "AI calls by feature and source", ["feature", "source"])
ALERTS = Counter("kashif_alerts_total", "Alerts created by kind", ["kind"])
WS_CONNECTIONS = Gauge("kashif_ws_connections", "Open WebSocket connections on this instance")
WS_EVENTS = Counter("kashif_ws_events_total", "Realtime events fanned out", ["kind"])
JOBS = Counter("kashif_jobs_total", "Background jobs processed", ["kind", "status"])
