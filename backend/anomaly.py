import sqlite3
import pandas as pd

from sklearn.ensemble import IsolationForest


def detect_anomalies():

    conn = sqlite3.connect("identity_risk.db")

    query = """
    SELECT
        user_id,
        last_login_days,
        aws_role,
        ad_status
    FROM users
    """

    df = pd.read_sql_query(query, conn)

    conn.close()

    # Convert categorical values to numeric

    df["aws_role"] = df["aws_role"].apply(
        lambda x: 1 if x == "Admin" else 0
    )

    df["ad_status"] = df["ad_status"].apply(
        lambda x: 1 if x == "disabled" else 0
    )

    # Features for AI model

    X = df[
        [
            "last_login_days",
            "aws_role",
            "ad_status"
        ]
    ]

    # Isolation Forest Model

    model = IsolationForest(
        contamination=0.20,
        random_state=42
    )

    model.fit(X)

    # Predict anomalies

    df["anomaly"] = model.predict(X)

    # Anomaly scores

    df["score"] = model.decision_function(X)

    # Keep only anomalous users

    anomalies = df[
        df["anomaly"] == -1
    ]

    # Sort by most risky

    anomalies = anomalies.sort_values(
        by="score"
    )

    return anomalies[
        [
            "user_id",
            "last_login_days",
            "score"
        ]
    ].to_dict(
        orient="records"
    )