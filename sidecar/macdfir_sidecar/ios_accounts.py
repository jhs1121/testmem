from __future__ import annotations

from pathlib import Path
from typing import Any

from .ios_telephony import apple_time, readonly


def parse_ios_accounts_database(path: Path, source: str, max_rows: int = 10000) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    try:
        conn = readonly(path)
    except Exception:
        return rows
    try:
        tables={str(row[0]).lower():str(row[0]) for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        table=tables.get("zaccounts") or tables.get("accounts") or tables.get("account")
        if not table:return rows
        cols={str(row[1]).lower():str(row[1]) for row in conn.execute(f'PRAGMA table_info("{table}")')}
        wanted=["z_pk","rowid","id","zusername","username","zaccountdescription","accountdescription","zdate","date","zowningbundleid","owningbundleid","zaccounttype","accounttype","zidentifier","identifier","zparentaccount","parentaccount"]
        selected=[cols[name] for name in wanted if name in cols]
        if not selected:return rows
        for rec in conn.execute("SELECT "+",".join(chr(34)+col+chr(34) for col in selected)+f' FROM "{table}" LIMIT ?',(max_rows,)):
            item={str(k).lower():v for k,v in dict(rec).items()}
            username=item.get("zusername") or item.get("username") or ""
            rows.append({"record_type":"ios_account","database":source,"account_id":item.get("z_pk") or item.get("rowid") or item.get("id"),"username":str(username)[:1000],"description":str(item.get("zaccountdescription") or item.get("accountdescription") or "")[:1000],"date_utc":apple_time(item.get("zdate") or item.get("date")),"owning_bundle_id":item.get("zowningbundleid") or item.get("owningbundleid") or "","account_type_id":item.get("zaccounttype") or item.get("accounttype") or "","identifier":str(item.get("zidentifier") or item.get("identifier") or "")[:1000],"parent_account_id":item.get("zparentaccount") or item.get("parentaccount") or "","manual_next_step":"iOS Accounts3.sqlite account row. Account type numeric ids often require joining ZACCOUNTTYPE in the original DB; usernames are account identifiers and do not imply possession of credentials."})
        type_table=tables.get("zaccounttype")
        if type_table:
            type_cols={str(row[1]).lower():str(row[1]) for row in conn.execute(f'PRAGMA table_info("{type_table}")')}
            selected_types=[type_cols[name] for name in ["z_pk","rowid","id","zaccounttypeidentifier","zdescription","zowningbundleid"] if name in type_cols]
            if selected_types:
                for rec in conn.execute("SELECT "+",".join(chr(34)+col+chr(34) for col in selected_types)+f' FROM "{type_table}" LIMIT 500'):
                    item={str(k).lower():v for k,v in dict(rec).items()}
                    rows.append({"record_type":"ios_account_type","database":source,"account_type_id":item.get("z_pk") or item.get("rowid") or item.get("id"),"type_identifier":item.get("zaccounttypeidentifier") or "","description":item.get("zdescription") or "","owning_bundle_id":item.get("zowningbundleid") or "","manual_next_step":"iOS Accounts3 account type row; use numeric id to manually enrich ios_account rows."})
    except Exception:
        return rows
    finally:
        conn.close()
    return rows
