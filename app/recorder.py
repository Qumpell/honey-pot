"""Store an event: write its row, then count it. Updating a row does not count it again."""
import asyncio

from prometheus_client import Counter

from app.db import Database
from app.stats import StatsManager
from app.utils import Classification, EventType, SupportedProtocols

PROM_EVENTS = Counter('honeypot_events_total', 'Events by classification', ['protocol', 'classification'])


class EventRecorder:
    def __init__(self, database: Database, stats: StatsManager | None = None):
        self.database = database
        self.stats = stats

    async def log_event(self, *, timestamp: str, src_ip: str, src_port: int, dst_port: int,
                        protocol: SupportedProtocols, event_type: EventType, raw: str, parsed: str = "",
                        classification: Classification = Classification.UNKNOWN, confidence: float = 0.0,
                        details: str = "{}", headers: str = "{}") -> int:
        row_id = await self.database.log_event(
            timestamp=timestamp, src_ip=src_ip, src_port=src_port, dst_port=dst_port, protocol=protocol,
            event_type=event_type, raw=raw, parsed=parsed, classification=classification,
            confidence=confidence, details=details, headers=headers)

        PROM_EVENTS.labels(protocol=protocol.value, classification=classification.value).inc()

        if self.stats:
            asyncio.create_task(self.stats.register_event(classification.value))

        return row_id

    async def update_details(self, row_id: int, details: str):
        await self.database.update_details(row_id, details)
