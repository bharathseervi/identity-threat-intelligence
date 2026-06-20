import sqlite3

conn = sqlite3.connect("identity_risk.db")

cursor = conn.cursor()

cursor.execute(
    "SELECT * FROM identity_mapping"
)

rows = cursor.fetchall()

for row in rows:
    print(row)

conn.close()