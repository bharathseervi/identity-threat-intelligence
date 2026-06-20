import sqlite3

conn = sqlite3.connect("identity_risk.db")

cursor = conn.cursor()

data = [
    (
        "Bharath",
        "bharath",
        "bharath.aws",
        "bharath@company.com"
    ),
    (
        "Rahul",
        "rahul",
        "rahul.aws",
        "rahul@company.com"
    ),
    (
        "Priya",
        "priya",
        "priya.aws",
        "priya@company.com"
    )
]

cursor.executemany("""
INSERT INTO identity_mapping
(
    person_name,
    ad_account,
    aws_account,
    okta_account
)
VALUES (?, ?, ?, ?)
""", data)

conn.commit()
conn.close()

print("Identity mappings inserted")