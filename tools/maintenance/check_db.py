import sqlite3, json

conn = sqlite3.connect('phishing.db')
cursor = conn.cursor()

cursor.execute("SELECT COUNT(*) FROM feature_library WHERE feature_type IN ('blacklist_url','blacklist_domain')")
total = cursor.fetchone()[0]
print(f"Total blacklist: {total}")

cursor.execute("SELECT feature_type, feature_value, description FROM feature_library WHERE feature_type IN ('blacklist_url','blacklist_domain') LIMIT 5")
rows = cursor.fetchall()
print(f"\nSample data:")
for r in rows:
    val = str(r[1])[:100]
    desc = str(r[2])[:60]
    print(f"  type={r[0]:15s} value={val}")
    print(f"                   desc={desc}")

cursor.execute("SELECT feature_value FROM feature_library WHERE feature_type='blacklist_url' LIMIT 3")
urls = cursor.fetchall()
print(f"\nURL samples:")
for u in urls:
    print(f"  {u[0]}")

cursor.execute("SELECT feature_value FROM feature_library WHERE feature_type='blacklist_domain' LIMIT 3")
domains = cursor.fetchall()
print(f"\nDomain samples:")
for d in domains:
    print(f"  {d[0]}")

conn.close()
