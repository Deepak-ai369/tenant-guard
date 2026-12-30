#!/usr/bin/env python3
"""tenant_guard - find the queries and tables that will leak one client's data to another.

A multi-tenant product is safe until one query forgets its tenant filter. It is one line
in a repository of thousands, it passes review because it looks like the others, and the
first sign of it is a customer seeing another customer's invoice.

This reads a schema and a set of queries and reports the places where tenant isolation is
missing, plus the tables where isolation depends on the application remembering rather
than the database enforcing it.

Usage:
    python3 tenant_guard.py schema.json queries.sql
    python3 tenant_guard.py --selftest
"""
import argparse
import json
import re
import sys

TENANT_COLUMNS = ("tenant_id", "org_id", "account_id", "workspace_id", "client_id")
SHARED_TABLES = ("country", "currency", "gst_rate", "state", "permission", "role")
WRITE = re.compile(r"^\s*(insert|update|delete)\b", re.IGNORECASE)


def tenant_column(table):
    """Which tenant column this table uses, if any."""
    for column in table.get("columns") or []:
        if column in TENANT_COLUMNS:
            return column
    return None


def audit_schema(schema):
    """Tables that hold tenant data without a database-level guard."""
    findings = []
    for table in schema.get("tables") or []:
        name = table.get("name") or "?"
        if name in SHARED_TABLES:
            continue
        column = tenant_column(table)
        if column is None:
            findings.append({"table": name, "problem": "no tenant column, so rows cannot be scoped"})
            continue
        if table.get("row_level_security") is not True:
            findings.append({"table": name,
                             "problem": "tenant column %s exists but row level security is off, "
                                        "so isolation depends on every query remembering" % column})
        if table.get("unique_index") and column not in table.get("unique_index", []):
            findings.append({"table": name,
                             "problem": "unique index does not include %s, so two tenants cannot "
                                        "reuse the same key" % column})
    return findings


def statement_texts(sql):
    """Split a .sql file into statements, dropping comments."""
    cleaned = re.sub(r"--[^\n]*", "", sql)
    return [part.strip() for part in cleaned.split(";") if part.strip()]


def audit_query(statement, tables):
    """Whether one statement can cross a tenant boundary."""
    lowered = statement.lower()
    touched = [table for table in tables if re.search(r"\b%s\b" % re.escape(table["name"]), lowered)]
    if not touched:
        return None
    if all(table["name"] in SHARED_TABLES for table in touched):
        return None

    scoped = any(re.search(r"\b%s\b" % column, lowered)
                 for table in touched for column in TENANT_COLUMNS)
    guarded = any(table.get("row_level_security") is True for table in touched)

    if scoped or guarded:
        return None
    names = ", ".join(table["name"] for table in touched)
    if WRITE.match(statement):
        return "%s: write on %s with no tenant filter" % (first_line(statement), names)
    return "%s: read on %s with no tenant filter" % (first_line(statement), names)


def first_line(statement):
    return " ".join(statement.split())[:60]


def audit(schema, sql):
    tables = schema.get("tables") or []
    schema_findings = audit_schema(schema)
    query_findings = []
    for statement in statement_texts(sql):
        finding = audit_query(statement, tables)
        if finding:
            query_findings.append(finding)
    return {"schema": schema_findings, "queries": query_findings}


def report(schema, sql):
    result = audit(schema, sql)
    lines = ["%d schema problem(s), %d query problem(s)."
             % (len(result["schema"]), len(result["queries"]))]
    for finding in result["schema"]:
        lines.append("  %-18s %s" % (finding["table"], finding["problem"]))
    for finding in result["queries"]:
        lines.append("  query: %s" % finding)
    return "\n".join(lines)


SCHEMA = {"tables": [
    {"name": "invoice", "columns": ["id", "tenant_id", "amount_paise"],
     "row_level_security": True, "unique_index": ["tenant_id", "number"]},
    {"name": "client", "columns": ["id", "tenant_id", "name"],
     "row_level_security": False, "unique_index": ["tenant_id", "email"]},
    {"name": "note", "columns": ["id", "body"], "row_level_security": False},
    {"name": "country", "columns": ["code", "name"]},
    {"name": "payment", "columns": ["id", "tenant_id"], "row_level_security": True,
     "unique_index": ["id"]},
    {"name": "refund", "columns": ["id", "tenant_id", "amount_paise"],
     "row_level_security": False, "unique_index": ["tenant_id", "id"]},
]}

SQL = """
-- scoped, fine
SELECT amount_paise FROM invoice WHERE tenant_id = $1;
SELECT * FROM country;
-- leaks
SELECT name FROM client;
UPDATE note SET body = 'x' WHERE id = 4;
SELECT * FROM refund;
-- guarded by row level security even without a filter
SELECT amount_paise FROM invoice WHERE number = 'INV-1';
"""


def selftest():
    result = audit(SCHEMA, SQL)

    schema_problems = {finding["table"]: finding["problem"] for finding in result["schema"]}
    assert "invoice" not in schema_problems, schema_problems
    assert "row level security is off" in schema_problems["client"], schema_problems
    assert "no tenant column" in schema_problems["note"], schema_problems
    assert "country" not in schema_problems, schema_problems
    assert "unique index does not include tenant_id" in schema_problems["payment"], schema_problems

    assert len(result["queries"]) == 3, result["queries"]
    assert result["queries"][0].startswith("SELECT name FROM client"), result["queries"]
    assert "write on note" in result["queries"][1], result["queries"]
    assert "read on refund" in result["queries"][2], result["queries"]

    text = report(SCHEMA, SQL)
    assert text.startswith("4 schema problem(s), 3 query problem(s)."), text
    print("all checks passed")


def main(argv):
    if "--selftest" in argv:
        selftest()
        return 0
    parser = argparse.ArgumentParser(description="Find missing tenant isolation in a schema and its queries.")
    parser.add_argument("schema")
    parser.add_argument("sql")
    args = parser.parse_args(argv[1:])
    with open(args.schema, encoding="utf-8") as handle:
        schema = json.load(handle)
    with open(args.sql, encoding="utf-8") as handle:
        sql = handle.read()
    print(report(schema, sql))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
