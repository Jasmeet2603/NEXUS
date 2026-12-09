def rule_based_risk(event):
    if event.failed_attempts >= 5:
        return "HIGH"
    elif event.failed_attempts >= 3:
        return "MEDIUM"
    else:
        return "LOW"