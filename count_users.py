import sqlite3
conn = sqlite3.connect("chat.db")
cursor = conn.cursor()
cursor.execute("SELECT COUNT(*) FROM users")
total_users = cursor.fetchone()[0]
print("Total registered users:", total_users)
conn.close()