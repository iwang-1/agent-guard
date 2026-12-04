"""Load raw SaaS identity telemetry (JSON lists) into DuckDB tables that the dbt project reads as sources."""
import duckdb


def load(db_path: str, grants: list[dict], usage: list[dict], principals: list[dict]):
    con = duckdb.connect(db_path)
    con.execute("CREATE OR REPLACE TABLE raw_grants(grant_id VARCHAR, principal_id VARCHAR, app VARCHAR, platform VARCHAR, scope VARCHAR, granted_at TIMESTAMP)")
    con.execute("CREATE OR REPLACE TABLE raw_api_usage(principal_id VARCHAR, app VARCHAR, scope_used VARCHAR, used_at TIMESTAMP)")
    con.execute("CREATE OR REPLACE TABLE raw_principals(principal_id VARCHAR, kind VARCHAR, owner VARCHAR, last_seen TIMESTAMP, is_ai_agent BOOLEAN)")
    for t, rows in (("raw_grants", grants), ("raw_api_usage", usage), ("raw_principals", principals)):
        if rows:
            cols = list(rows[0])
            con.executemany(f"INSERT INTO {t}({','.join(cols)}) VALUES ({','.join('?' * len(cols))})", [[r[c] for c in cols] for r in rows])
    con.close()
