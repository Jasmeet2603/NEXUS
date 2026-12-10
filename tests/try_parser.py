from datetime import datetime, timezone
from normalizer.event import Event
from normalizer.parse_ssh import parse_line
from detection.rules import rule_based_risk

events = []

with open("data/victim_auth.log", encoding="utf-8") as f:
    for line in f:
        event = parse_line(line, len(events) + 1)
        if event:
            events.append(event)

print(f"Parsed {len(events)} events\n")

failures = {}
for event in events:
    if event.result == "failure":
        failures[event.src_ip] = failures.get(event.src_ip, 0) + event.failed_attempts

print("Failed logins per source IP:")
for ip, count in failures.items():
    summary = Event(
        event_id="summary",
        timestamp=datetime.now(timezone.utc),
        source_type="identity",
        action="login",
        result="failure",
        src_ip=ip,
        failed_attempts=count,
    )
    print(f"{ip:<15} | failures={count:<2} | {rule_based_risk(summary)}")