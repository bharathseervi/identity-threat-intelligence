import pandas as pd
import random

users = [f"u{i}" for i in range(1, 51)]

# AD DATA
ad = []
for u in users:
    ad.append({
        "user_id": u,
        "status": random.choice(["active", "disabled"]),
        "department": random.choice(["eng", "finance", "hr"])
    })

# AWS DATA
aws = []
for u in users:
    aws.append({
        "user_id": u,
        "role": random.choice(["Admin", "ReadOnly", "DevOps", "None"]),
        "last_login_days": random.randint(1, 200)
    })

# OKTA DATA
okta = []
for u in users:
    okta.append({
        "user_id": u,
        "apps": random.choice([
            "Slack;AWS",
            "Gmail",
            "AWS;Gmail;Slack",
            "Gmail;Salesforce"
        ])
    })

pd.DataFrame(ad).to_csv("data/ad.csv", index=False)
pd.DataFrame(aws).to_csv("data/aws.csv", index=False)
pd.DataFrame(okta).to_csv("data/okta.csv", index=False)

print("Data generated!")