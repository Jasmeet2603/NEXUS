from datetime import datetime, timezone
from normalizer.event import Event
from detection.rules import rule_based_risk

test_cases = [
    ("alice",         "10.0.0.11",    0,  "LOW"),
    ("bob",           "10.0.0.12",    1,  "LOW"),
    ("carol",         "10.0.0.13",    2,  "LOW"),
    ("dave",          "10.0.0.14",    3,  "MEDIUM"),
    ("erin",          "10.0.0.15",    4,  "MEDIUM"),
    ("root",          "172.16.0.10",  5,  "HIGH"),
    ("admin",         "192.168.1.25", 8,  "HIGH"),
    ("administrator", "172.16.0.10",  10, "HIGH"),
    ("guest",         "203.0.113.7",  6,  "HIGH"),
    ("svc_backup",    "198.51.100.9", 3,  "MEDIUM"),
]

passed = 0

for i, (user, ip, failed, expected) in enumerate(test_cases, start=1):
    event = Event(
        event_id=f"evt-{i:06d}",
        timestamp=datetime.now(timezone.utc),
        source_type="identity",
        action="login",
        result="failure",
        user=user,
        src_ip=ip,
        failed_attempts=failed,
    )
    level = rule_based_risk(event)
    status = "PASS" if level == expected else "FAIL"
    if status == "PASS":
        passed += 1
    print(f"{event.event_id} | {user:<14} | {ip:<15} | failed={failed:<2} | {level:<6} | {status}")

print(f"\n{passed}/{len(test_cases)} tests passed")