# Import SQLite to access the incidents database
import sqlite3

# Connect to the project database
conn = sqlite3.connect("incidents.db")

# Fetch the latest incidents including their fingerprints
query = """
SELECT incident_id, fingerprint, endpoint, alert_status, started_at, updated_at
FROM incidents
ORDER BY incident_id DESC
LIMIT 10
"""

# Execute the query
rows = conn.execute(query).fetchall()

# Display the results
for row in rows:
    print(row)

# Close the database connection
conn.close()