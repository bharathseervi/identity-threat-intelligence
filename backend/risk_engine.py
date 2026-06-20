def compute_risk(user):
    score = 0

    # orphan access
    if user.get("ad_status") == "disabled" and user.get("role") != "None":
        score += 40

    # admin risk
    if user.get("role") == "Admin":
        score += 30

    # dormant user
    if user.get("last_login_days", 0) > 90:
        score += 20

    # many apps
    if len(user.get("apps", "").split(";")) > 2:
        score += 10

    return score


def classify(score):
    if score > 80:
        return "CRITICAL"
    elif score > 50:
        return "HIGH"
    elif score > 25:
        return "MEDIUM"
    return "LOW"