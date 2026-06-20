import sqlite3

conn = sqlite3.connect("identity_risk.db")

cursor = conn.cursor()

cursor.execute("""
CREATE TABLE IF NOT EXISTS identity_mapping (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    person_name TEXT,
    ad_account TEXT,
    aws_account TEXT,
    okta_account TEXT
)
""")

conn.commit()
conn.close()

print("identity_mapping table created successfully")