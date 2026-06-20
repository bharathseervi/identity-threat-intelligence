from fastapi import FastAPI
from fastapi.responses import FileResponse
import sqlite3

from backend.pdf_report import generate_pdf
from backend.anomaly import detect_anomalies

app = FastAPI()

DB = "identity_risk.db"


def get_connection():
    return sqlite3.connect(DB)


@app.get("/")
def home():
    return {
        "message": "Identity Risk Intelligence API Running"
    }


# =====================================
# USERS
# =====================================

@app.get("/users")
def users():

    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM users")

    rows = cursor.fetchall()

    conn.close()

    return [
        {
            "id": row[0],
            "user_id": row[1],
            "department": row[2],
            "ad_status": row[3],
            "aws_role": row[4],
            "okta_apps": row[5],
            "last_login_days": row[6]
        }
        for row in rows
    ]


# =====================================
# RISK ENGINE
# =====================================

@app.get("/risk")
def risk():

    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM users")

    rows = cursor.fetchall()

    conn.close()

    results = []

    for row in rows:

        score = 0

        if row[3] == "disabled":
            score += 40

        if row[4] == "Admin":
            score += 30

        if row[6] > 90:
            score += 20

        if "Salesforce" in row[5]:
            score += 10

        if score >= 80:
            level = "CRITICAL"
        elif score >= 50:
            level = "HIGH"
        elif score >= 30:
            level = "MEDIUM"
        else:
            level = "LOW"

        results.append({
            "user": row[1],
            "department": row[2],
            "score": score,
            "risk": level
        })

    return results


# =====================================
# OFFBOARDING GAPS
# =====================================

@app.get("/offboarding-gaps")
def offboarding():

    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT *
        FROM users
        WHERE ad_status='disabled'
        AND aws_role='Admin'
    """)

    rows = cursor.fetchall()

    conn.close()

    return [
        {
            "user_id": row[1],
            "department": row[2],
            "issue": "Disabled AD account with active AWS Admin access"
        }
        for row in rows
    ]


# =====================================
# PRIVILEGE ABUSE
# =====================================

@app.get("/privilege-abuse")
def privilege_abuse():

    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
SELECT user_id,
       ad_status,
       aws_role,
       okta_apps
FROM users
LIMIT 20
""")

    rows = cursor.fetchall()

    conn.close()

    return [
        {
            "user_id": row[1],
            "department": row[2],
            "risk": "High Privilege Account"
        }
        for row in rows
    ]


# =====================================
# AI EXPLANATION
# =====================================

@app.get("/explain/{user_id}")
def explain(user_id: str):

    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute(
        "SELECT * FROM users WHERE user_id=?",
        (user_id,)
    )

    row = cursor.fetchone()

    conn.close()

    if not row:
        return {
            "error": "User not found"
        }

    reasons = []

    if row[3] == "disabled":
        reasons.append(
            "Account disabled in Active Directory"
        )

    if row[4] == "Admin":
        reasons.append(
            "AWS Administrator privileges assigned"
        )

    if row[6] > 90:
        reasons.append(
            "Dormant account (>90 days inactive)"
        )

    if "Salesforce" in row[5]:
        reasons.append(
            "Access to Salesforce"
        )

    return {
        "user_id": row[1],
        "department": row[2],
        "reasons": reasons,
        "recommendation":
        "Review permissions and remove unnecessary access."
    }


# =====================================
# HEATMAP
# =====================================

@app.get("/heatmap")
def heatmap():

    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT department,
               COUNT(*)
        FROM users
        GROUP BY department
    """)

    rows = cursor.fetchall()

    conn.close()

    return [
        {
            "department": row[0],
            "count": row[1]
        }
        for row in rows
    ]


# =====================================
# LOGIN EVENTS
# =====================================

@app.get("/login-events")
def login_events():

    return [
        {"day": "Mon", "logins": 120},
        {"day": "Tue", "logins": 150},
        {"day": "Wed", "logins": 180},
        {"day": "Thu", "logins": 140},
        {"day": "Fri", "logins": 210},
        {"day": "Sat", "logins": 90},
        {"day": "Sun", "logins": 70}
    ]


# =====================================
# AUDIT REPORT
# =====================================

@app.get("/audit-report")
def audit_report():

    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute(
        "SELECT COUNT(*) FROM users"
    )

    total = cursor.fetchone()[0]

    cursor.execute("""
        SELECT COUNT(*)
        FROM users
        WHERE aws_role='Admin'
    """)

    admins = cursor.fetchone()[0]

    cursor.execute("""
        SELECT COUNT(*)
        FROM users
        WHERE ad_status='disabled'
    """)

    disabled = cursor.fetchone()[0]

    conn.close()

    return {
        "total_users": total,
        "admin_accounts": admins,
        "disabled_accounts": disabled
    }


# =====================================
# IDENTITY CORRELATION
# =====================================

@app.get("/identity-correlation")
def identity_correlation():

    conn = get_connection()
    cursor = conn.cursor()

    try:

        cursor.execute("""
            SELECT *
            FROM identity_mapping
        """)

        rows = cursor.fetchall()

        conn.close()

        return [
            {
                "person": row[1],
                "ad": row[2],
                "aws": row[3],
                "okta": row[4]
            }
            for row in rows
        ]

    except:

        conn.close()

        return []


# =====================================
# IDENTITY GRAPH
# =====================================

@app.get("/identity-graph")
def identity_graph():

    conn = get_connection()

    cursor = conn.cursor()

    cursor.execute("""
        SELECT user_id,
               ad_status,
               aws_role,
               okta_apps
        FROM users
        LIMIT 50
    """)

    rows = cursor.fetchall()

    conn.close()

    node_set = set()

    nodes = []
    edges = []

    for row in rows:

        user = row[0]
        ad = f"AD-{row[1]}"
        aws = f"AWS-{row[2]}"
        okta = f"OKTA-{row[3]}"

        for node in [user, ad, aws, okta]:

            if node not in node_set:

                node_set.add(node)

                nodes.append({
                    "id": node
                })

        edges.append({
            "source": user,
            "target": ad
        })

        edges.append({
            "source": user,
            "target": aws
        })

        edges.append({
            "source": user,
            "target": okta
        })

    return {
        "nodes": nodes,
        "edges": edges
    }

# =====================================
# COMPLIANCE
# =====================================

@app.get("/compliance")
def compliance():

    return {
        "NIST_AC2": 85,
        "NIST_AC6": 92,
        "GDPR_Article32": 88,
        "CIS_Control_5": 90
    }


# =====================================
# ANOMALIES
# =====================================

@app.get("/anomalies")
def anomalies():

    return detect_anomalies()

# =====================================
# PDF DOWNLOAD
# =====================================

@app.get("/download-pdf")
def download_pdf():

    generate_pdf()

    return FileResponse(
        path="audit_report.pdf",
        filename="Identity_Risk_Audit_Report.pdf",
        media_type="application/pdf"
    )


# =====================================
# SAMPLE DATA
# =====================================

@app.get("/sample")
def sample():

    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT *
        FROM users
        LIMIT 20
    """)

    rows = cursor.fetchall()

    conn.close()

    return rows