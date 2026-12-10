import re
from datetime import datetime, timezone
from normalizer.event import Event

FAILED = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
ACCEPTED = re.compile(
    r"Accepted password for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
REPEATED = re.compile(r"message repeated (?P<n>\d+) times")


def parse_line(line, counter):
    line = line.strip()

    match = FAILED.search(line)
    if match:
        result = "failure"
        repeated = REPEATED.search(line)
        failed = int(repeated.group("n")) if repeated else 1
    else:
        match = ACCEPTED.search(line)
        if not match:
            return None
        result = "success"
        failed = 0

    return Event(
        event_id=f"evt-{counter:06d}",
        timestamp=datetime.now(timezone.utc),
        source_type="identity",
        action="login",
        result=result,
        user=match.group("user"),
        src_ip=match.group("ip"),
        dst_port=22,
        failed_attempts=failed,
        raw=line,
        context={"src_port": int(match.group("port"))},
    )