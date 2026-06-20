import sqlite3
import random

conn = sqlite3.connect("identity_risk.db")

cursor = conn.cursor()

departments = [
    "Engineering",
    "Finance",
    "HR",
    "Operations"
]

for i in range(500):

    cursor.execute("""
    INSERT INTO users(
        user_id,
        department,
        ad_status,
        aws_role,
        okta_apps,
        last_login_days
    )
    VALUES(?,?,?,?,?,?)
    """, (

        f"u{i}",

        random.choice(departments),

        random.choice([
            "active",
            "disabled"
        ]),

        random.choice([
            "Admin",
            "ReadOnly",
            "Developer"
        ]),

        random.choice([
            "AWS;Slack",
            "Gmail",
            "Salesforce"
        ]),

        random.randint(1,180)
    ))

conn.commit()
conn.close()