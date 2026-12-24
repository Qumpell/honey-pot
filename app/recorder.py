"""Store an event: write its row, then count it. Updating a row does not count it again."""
import asyncio

from prometheus_client import Counter

from app.db import Database
from app.stats import StatsManager
from app.utils import Event

PROM_EVENTS = Counter('honeypot_events_total', 'Events by classification', ['protocol', 'classification'])


class EventRecorder:
    def __init__(self, database: Database, stats: StatsManager | None = None):
        self.database = database
        self.stats = stats

    async def log_event(self, event: Event) -> int:
        row_id = await self.database.log_event(event)

        PROM_EVENTS.labels(protocol=event.protocol.value, classification=event.classification.value).inc()

        if self.stats:
            asyncio.create_task(self.stats.register_event(event.classification.value))

        return row_id

    async def update_details(self, row_id: int, details: str):
        await self.database.update_details(row_id, details)
