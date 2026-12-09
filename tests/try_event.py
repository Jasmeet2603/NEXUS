from datetime import datetime, timezone
from normalizer.event import Event

e = Event(
    event_id="evt-000001",
    timestamp=datetime.now(timezone.utc),
    source_type="identity",
    action="login",
    result="failure",
    user="admin",
    src_ip="192.168.1.25",
    failed_attempts=8,
)
print(e)