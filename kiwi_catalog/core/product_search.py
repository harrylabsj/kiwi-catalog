"""Free-text matching shared by public listings and merchant publications."""

from __future__ import annotations

import re
import sqlite3
import unicodedata

_HAN = r"[\u3400-\u9fff]"
# In a Chinese title, an inline Latin alias can separate the brand and product,
# e.g. 得力（deli）螺丝刀. Leave numeric model and size qualifiers in the title.
_TITLE_SEPARATOR = re.compile(rf"(?<={_HAN})(?:\s*\([a-z][a-z .&'+-]*\)\s*|\s+)(?={_HAN})")


def _product_title_matches(title: str | None, brand: str | None, query: str) -> bool:
    title = unicodedata.normalize("NFKC", title or "").casefold()
    brand = unicodedata.normalize("NFKC", brand or "").casefold()
    compact_title = _TITLE_SEPARATOR.sub("", title)
    branded_title = brand + compact_title
    return all(term in title or term in branded_title for term in query.split())


def product_text_predicate(
    conn: sqlite3.Connection, query: str, columns: tuple[str, ...],
) -> tuple[str, list[str]]:
    """Keep literal matches across the supplied public fields; match Chinese terms on one product."""
    escaped = query.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    clauses = [f"{column} like ? escape '\\'" for column in columns]
    params = [f"%{escaped}%"] * len(columns)
    normalized = unicodedata.normalize("NFKC", query).casefold()
    if re.search(_HAN, normalized):
        # Callers can also supply their own SQLite connections. Register once
        # so a second search on the same connection can coexist with open cursors.
        if not conn.execute("select 1 from pragma_function_list where name = 'kiwi_product_title_matches'").fetchone():
            conn.create_function("kiwi_product_title_matches", 3, _product_title_matches, deterministic=True)
        brand = "brand" if "brand" in columns else "NULL"
        clauses.append(f"kiwi_product_title_matches(title, {brand}, ?)")
        params.append(normalized)
    return "(" + " or ".join(clauses) + ")", params
