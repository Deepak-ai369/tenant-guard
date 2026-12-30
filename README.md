# tenant_guard

Find the queries and tables that will leak one client's data to another.

A multi-tenant product is safe until one query forgets its tenant filter. It is one line
in a repository of thousands, it passes review because it looks like the lines above it,
and the first sign of it is a customer seeing another customer's invoice.

## Run it

```bash
python3 tenant_guard.py schema.json queries.sql
python3 tenant_guard.py --selftest
```

Schema input:

```json
{"tables": [{"name": "invoice", "columns": ["id", "tenant_id", "amount_paise"],
             "row_level_security": true, "unique_index": ["tenant_id", "number"]}]}
```

## What it flags

- a table with no tenant column at all, so its rows cannot be scoped
- a table with a tenant column but row level security off, where isolation depends on
  every query in the codebase remembering
- a unique index that does not include the tenant column, so two clients cannot reuse the
  same invoice number
- any read or write statement that touches a tenant table with no tenant filter and no
  row level security behind it
- shared reference tables are skipped, so a country or currency lookup does not cry wolf

## Limits

It reads SQL text and a schema description, not a live database. A query built at runtime
by string concatenation will only be caught if the tenant filter appears in the text, so
the honest reading is that a clean report is not proof of safety, only that nothing
obvious is missing. Run it as a gate on the diff rather than as an audit.

Python 3 standard library only.

Deepak Adhikari - https://deepak-ai369.github.io
