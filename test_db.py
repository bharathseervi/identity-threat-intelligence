import sqlite3

conn = sqlite3.connect("identity_risk.db")

cursor = conn.cursor()

cursor.execute("SELECT COUNT(*) FROM users")

count = cursor.fetchone()[0]

print("Total Users:", count)

conn.close()