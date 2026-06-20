import sqlite3

conn = sqlite3.connect("identity_risk.db")

cursor = conn.cursor()

cursor.execute("""
CREATE TABLE IF NOT EXISTS users(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id TEXT,
    department TEXT,
    ad_status TEXT,
    aws_role TEXT,
    okta_apps TEXT,
    last_login_days INTEGER
)
""")

conn.commit()
conn.close()