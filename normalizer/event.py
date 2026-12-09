from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional


@dataclass
class Event:
    event_id: str
    timestamp: datetime
    source_type: str
    action: str
    result: str
    user: Optional[str] = None
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    dst_port: Optional[int] = None
    host: Optional[str] = None
    failed_attempts: int = 0
    raw: str = ""
    context: dict = field(default_factory=dict)
    risk_score: float = 0.0