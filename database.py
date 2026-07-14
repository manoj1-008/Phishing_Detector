import sqlite3

DB_NAME = "phishing_scans.db"

def create_table():

    conn = sqlite3.connect(DB_NAME)

    cursor = conn.cursor()

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS scans(

        id INTEGER PRIMARY KEY AUTOINCREMENT,

        domain TEXT,

        score INTEGER,

        verdict TEXT,

        scan_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
    """)

    conn.commit()
    conn.close()


def save_scan(domain, score, verdict):

    conn = sqlite3.connect(DB_NAME)

    cursor = conn.cursor()

    cursor.execute("""
    INSERT INTO scans(
        domain,
        score,
        verdict
    )
    VALUES(?,?,?)
    """, (domain, score, verdict))

    conn.commit()
    conn.close()


def get_scans():

    conn = sqlite3.connect(DB_NAME)

    cursor = conn.cursor()

    cursor.execute("""
    SELECT *
    FROM scans
    ORDER BY id DESC
    """)

    rows = cursor.fetchall()

    conn.close()

    return rows


def get_total_scans():

    conn = sqlite3.connect(DB_NAME)

    cursor = conn.cursor()

    cursor.execute("""
    SELECT COUNT(*)
    FROM scans
    """)

    count = cursor.fetchone()[0]

    conn.close()

    return count


def get_high_risk_scans():

    conn = sqlite3.connect(DB_NAME)

    cursor = conn.cursor()

    cursor.execute("""
    SELECT COUNT(*)
    FROM scans
    WHERE score >= 70
    """)

    count = cursor.fetchone()[0]

    conn.close()

    return count