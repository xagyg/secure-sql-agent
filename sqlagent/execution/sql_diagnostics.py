# Copyright (c) 2026 Brad Long
# Author: Brad Long

import re
from contextlib import closing

from sqlglot import exp

from sqlagent.controls.sql_policy import parse_single_sql, query_scopes
from sqlagent.adaptive.semantic_model import default_semantic_model
from sqlagent.controls.security_utils import (
    contains_case_insensitive,
    full_table_name,
    get_denied_columns,
)
from sqlagent.execution.engines import active_engine
from sqlagent.execution.sql_execution import get_connection


# ---------------------------------------------------------------------------
# Semantic column aliases
# ---------------------------------------------------------------------------
# The column vocabulary is the semantic model's column labels, aliases and
# column terms (config/databases/<database>/semantic/), the same words the
# catalog uses to pick tables and shows the LLM. Here it is read the other way
# round: the model wrote an alias ("phone") or label as if it were a column, so
# map it back to the physical column (employees.home_phone). This NEVER
# bypasses authorisation: a denied column is reported as such.


# ---------------------------------------------------------------------------
# Schema diagnostics
# ---------------------------------------------------------------------------

def get_physical_columns(full_table):
    """Return physical columns for internal diagnostics only."""
    schema_name, table_name = full_table.split(".", 1)

    # closing(): a DB-API "with connection" block only ends the
    # transaction, it does not close the connection.
    with closing(get_connection()) as conn:
        return active_engine().physical_columns(conn, schema_name, table_name)


def get_column_alias(full_table, column_name, semantic=None):
    """
    The physical column that column_name is another name for on this
    table (a column label, alias or column term in the semantic model),
    or None. A bare table name is in the default schema.
    """
    semantic = semantic if semantic is not None else default_semantic_model()
    return semantic.physical_column_for(full_table_name(full_table), column_name)


def extract_missing_column(error_text):
    """
    Return the bare column name from the database's "no such column"
    error, or None. The wording is the engine's (see its
    missing_column()); any table qualifier is dropped because the alias
    lookup that follows works on plain column names.
    """
    return active_engine().missing_column(error_text)


def diagnose_sql_error(sql, error, security, semantic=None):
    """
    Diagnose "no such column" errors. semantic is
    the catalog's semantic model (the default model if omitted).

    Physical schema details remain internal and are not sent to Ollama.
    """
    error_text = str(error)

    column_name = extract_missing_column(error_text)

    if not column_name:
        return None

    try:
        tree = parse_single_sql(sql)
    except ValueError:
        return None

    referenced_tables = []

    for table in tree.find_all(exp.Table):
        full_table = full_table_name(table.name, table.db)

        if not any(
            existing.lower() == full_table.lower() for existing in referenced_tables
        ):
            referenced_tables.append(full_table)

    alias_matches = []

    for full_table in referenced_tables:
        physical_alias = get_column_alias(full_table, column_name, semantic)

        if not physical_alias:
            continue

        try:
            physical_columns = get_physical_columns(full_table)
        except Exception:
            continue

        actual_column = next(
            (
                column
                for column in physical_columns
                if column.lower() == physical_alias.lower()
            ),
            None,
        )

        if actual_column is None:
            continue

        denied = get_denied_columns(security, full_table)
        authorised = not contains_case_insensitive(denied, actual_column)

        alias_matches.append({
            "table": full_table,
            "column": actual_column,
            "alias": column_name,
            "authorised": authorised,
        })

    if alias_matches:
        error_type = (
            "invalid_column_alias_authorised"
            if any(match["authorised"] for match in alias_matches)
            else "invalid_column_alias_denied"
        )
    else:
        error_type = "invalid_column"

    return {
        "error_type": error_type,
        "column": column_name,
        "tables": referenced_tables,
        "matches": alias_matches,
    }

# ---------------------------------------------------------------------------
# JSON / JSONB type errors
# ---------------------------------------------------------------------------
# A column of type json/jsonb used as plain text or a number ("name =
# 'Australia'", "quantity * standard_price") fails with e.g. "invalid input
# syntax for type json" or "operator does not exist: numeric * jsonb". The
# raw error doesn't say WHICH column is JSON, and a small model asked to
# correct it tends to strip a correct ->>'en_US' and keep the real
# mistake. This names the JSON columns the failed SQL uses, each with its
# note from the semantic model (how to read it), so the retry is told
# exactly what to change.
#
# Only columns in the role's catalog are named: the catalog never holds an
# unauthorised table or a denied column, and the schema these columns
# come from has already been shown to the model.

_JSON_TYPES = ("json", "jsonb")
_JSON_ERROR = re.compile(r"\bjsonb?\b", re.IGNORECASE)


def is_json_type_error(error_text):
    """True when the database error is about a json/jsonb value."""
    return bool(_JSON_ERROR.search(str(error_text or "")))


def _tables_by_reference(tree, catalog):
    """
    (tables_for, other_sources) for a parsed query. tables_for maps each
    way the SQL refers to a catalog table - its alias, and its bare name -
    to [catalog table], first use first. other_sources: references to
    anything else (a table outside the catalog, a table function), whose
    columns can't be known.
    """
    tables_for, other_sources = {}, set()
    for table in tree.find_all(exp.Table):
        reference = (table.alias_or_name or table.name).lower()
        full = catalog.resolve_table_name(full_table_name(table.name, table.db))
        if full and full in catalog.tables and isinstance(table.this, exp.Identifier):
            entry = catalog.tables[full]
            for key in (reference, table.name.lower()):
                bucket = tables_for.setdefault(key, [])
                if all(entry is not t for t in bucket):
                    bucket.append(entry)
        else:
            other_sources.add(reference)
    return tables_for, other_sources


def _first_table_by_reference(tree, catalog):
    """reference (alias or bare name) -> the catalog table it names."""
    tables_for, _ = _tables_by_reference(tree, catalog)
    return {reference: bucket[0] for reference, bucket in tables_for.items()}


def json_columns_in_sql(sql, catalog):
    """
    [(table, column, note)] for the json/jsonb columns the SQL refers to,
    in order of first use. table is the bare table name, note the column's
    semantic label/description ("" when it has none). Unparseable SQL, or
    a column that can't be tied to one catalog table, is skipped.
    """
    try:
        tree = parse_single_sql(sql)
    except ValueError:
        return []

    by_alias = _first_table_by_reference(tree, catalog)

    def column_of(table, name):
        return next((c for c in table["columns"]
                     if c["name"].lower() == name.lower()), None)

    found, seen = [], set()
    for column in tree.find_all(exp.Column):
        if column.table:
            candidates = [by_alias.get(column.table.lower())]
        else:
            # Unqualified: only when exactly one referenced table has it.
            owners = {id(t): t for t in by_alias.values() if column_of(t, column.name)}
            candidates = list(owners.values()) if len(owners) == 1 else []

        for table in candidates:
            if not table:
                continue
            info = column_of(table, column.name)
            if not info or str(info.get("type", "")).lower() not in _JSON_TYPES:
                continue
            key = (table["name"].lower(), info["name"].lower())
            if key in seen:
                continue
            seen.add(key)
            note = info.get("description") or ""
            found.append((table["name"], info["name"], note))

    return found


def json_correction_hint(sql, error_text, catalog):
    """
    The JSON COLUMNS block for correct_sql(), or "" when the error isn't
    about json or the SQL names no json column.
    """
    if not is_json_type_error(error_text):
        return ""

    columns = json_columns_in_sql(sql, catalog)
    if not columns:
        return ""

    lines = ["JSON COLUMNS IN THE FAILED SQL"]
    for table, column, note in columns:
        if note.upper().startswith("JSON"):
            line = f"- {table}.{column}: {note}"
        else:
            line = f"- {table}.{column} is JSONB" + (f": {note}" if note else "")
        lines.append(line)
    lines += [
        "A JSONB column cannot be compared with text or used in arithmetic",
        "as it is. Read a value out of it with ->> and cast it when a number",
        "is needed, e.g. (col->>'1')::numeric. Keep every ->> that is",
        "already applied to a JSONB column; do not remove it.",
    ]
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Missing columns
# ---------------------------------------------------------------------------
# The model often writes a column from memory of another Odoo version or
# ERP (hr_version.contract_end_date for contract_date_end, project_task.hours
# for allocated_hours) and, told only "column does not exist", sends the
# same SQL back. This names the table the column was looked for in, the
# closest real columns, the table's own note from the semantic model, and
# any other table in the query that does have that column - so the retry
# has something to go on, or is told plainly that nothing similar exists.
#
# Only the role's catalog is used: it never holds an unauthorised table or
# a denied column, so nothing here can name data the role can't see.

MISSING_COLUMN_MIN_SCORE = 70     # weakest suggestion shown
MISSING_COLUMN_SUGGESTIONS = 3
MISSING_COLUMN_NOTE_CHARS = 400   # table note, trimmed to this
MISSING_COLUMN_DETAILED = 6       # columns explained in full; the rest are listed

_QUALIFIED_MISSING = re.compile(
    r'column\s+"?([A-Za-z_][\w$]*)"?\s*\.\s*"?([A-Za-z_][\w$]*)"?\s+does not exist',
    re.IGNORECASE)


def _words(name):
    return name.replace("_", " ").lower()


def column_similarity(missing, candidate):
    """
    0-100: how likely `candidate` is the column meant by `missing`.
    Whole-name similarity, word order (contract_end_date ~
    contract_date_end) and word subsets (hours ~ allocated_hours, scaled
    down a little). A bare "id" never counts: nearly every *_id contains
    it.
    """
    from rapidfuzz import fuzz
    if candidate.lower() == "id":
        return 0
    a, b = missing.lower(), candidate.lower()
    return max(fuzz.ratio(a, b),
               fuzz.token_sort_ratio(_words(a), _words(b)),
               0.9 * fuzz.token_set_ratio(_words(a), _words(b)))


def _similar_columns(missing, table):
    """[(score, column name)] best first, from names, labels and aliases."""
    try:
        import rapidfuzz  # noqa: F401  (pinned; without it, names only)
        fuzzy = True
    except ImportError:
        fuzzy = False

    scored = {}
    for column in table["columns"]:
        name = column["name"]
        words = [column.get("label") or ""] + list(column.get("aliases") or ())
        if any(w and _words(w) == _words(missing) for w in words):
            scored[name] = 100           # the model used the column's label
            continue
        if fuzzy:
            score = column_similarity(missing, name)
            if score >= MISSING_COLUMN_MIN_SCORE:
                scored[name] = score
    return sorted(((round(s), n) for n, s in scored.items()),
                  key=lambda item: (-item[0], item[1]))[:MISSING_COLUMN_SUGGESTIONS]


def similar_tables(missing, tables):
    """
    The closest names in `tables` to a table the model wrote that isn't
    in the schema ("order details" -> order_details), best first, at most
    MISSING_COLUMN_SUGGESTIONS. Same scoring as columns; [] without
    rapidfuzz.
    """
    try:
        import rapidfuzz  # noqa: F401
    except ImportError:
        return []
    wanted = missing.strip('"[]`').split(".")[-1]
    scored = {}
    for table in tables:
        name = table.split(".")[-1]
        score = column_similarity(wanted, name)
        if score >= MISSING_COLUMN_MIN_SCORE:
            scored[name] = max(score, scored.get(name, 0))
    ranked = sorted(scored.items(), key=lambda item: (-item[1], item[0]))
    return [name for name, _ in ranked[:MISSING_COLUMN_SUGGESTIONS]]


def missing_column_hint(sql, error_text, catalog, unknown=None):
    """
    The COLUMN NOT FOUND block for correct_sql(), or "" when the error
    isn't a missing column or its table can't be found in the catalog.
    unknown: [(column, qualifier, table)] from find_unknown_columns() -
    every column the pre-execution check found missing, all covered in
    one block; otherwise the one the database error names.
    """
    if unknown:
        wanted = [(column, qualifier) for column, qualifier, _ in unknown]
    else:
        column_name = extract_missing_column(str(error_text or ""))
        if not column_name:
            return ""
        match = _QUALIFIED_MISSING.search(str(error_text).splitlines()[0])
        qualifier = match.group(1) if match and \
            match.group(2).lower() == column_name.lower() else None
        wanted = [(column_name, qualifier)]
    try:
        tree = parse_single_sql(sql)
    except ValueError:
        return ""

    by_reference = _first_table_by_reference(tree, catalog)
    if not by_reference:
        return ""

    lines = ["COLUMN NOT FOUND"]
    noted = set()            # each table's note once
    for column_name, qualifier in wanted[:MISSING_COLUMN_DETAILED]:
        lines += _missing_column_lines(tree, by_reference, column_name,
                                       qualifier, noted)
        lines += _link_table_lines(catalog, by_reference, column_name, qualifier)
    if len(lines) == 1:
        return ""
    rest = wanted[MISSING_COLUMN_DETAILED:]
    if rest:
        lines.append("- Also not found: " + ", ".join(
            f"{qualifier}.{column}" if qualifier else column
            for column, qualifier in rest))
    lines += [
        "Use only columns that the schema lists for each table. If none of",
        "the closest columns means what the question asks, the data may not",
        "be recorded: return DATA_NOT_AVAILABLE rather than invent a column.",
    ]
    return "\n".join(lines) + "\n"


# Most "connects through" suggestions per missing column.
LINK_TABLE_SUGGESTIONS = 3

# A column that references the table from more tables than this is
# bookkeeping, not a way to reach anything: Odoo's create_uid / write_uid
# point at res_users from every table.
LINK_TABLE_COMMON_REFERENCE = 10


def _link_table_lines(catalog, by_reference, column_name, qualifier):
    """
    How the table the SQL looked in (its qualifier) reaches a column it
    doesn't have, through a relationship: a table that references it and
    has the column (a.businessentityid -> person.businessentityaddress has
    addressid and businessentityid), or a table it references that has
    the column. AdventureWorks Q75: told only that businessentityid is on
    person, the correction joined businessentity.businessentityid =
    address.addressid. Only the role's own relationships are used (the
    catalog's are filtered), so nothing hidden is named.
    """
    if not qualifier:
        return []
    table = by_reference.get(qualifier.lower())
    if table is None:
        return []
    own = f"{table['schema']}.{table['name']}".lower()
    wanted = column_name.lower()

    def has(full_name):
        entry = catalog.tables.get(full_name)
        return entry is not None and any(
            c["name"].lower() == wanted for c in entry["columns"])

    relationships = [r for r in getattr(catalog, "foreign_keys", None) or []
                     if len(r["from_columns"]) == 1]
    # How many tables reference this one through each column name.
    referencing = {}
    for r in relationships:
        if r["to_table"].lower() == own:
            referencing.setdefault(r["from_columns"][0].lower(), set()).add(
                r["from_table"].lower())

    # A table this one references comes first: one row each, so it is a
    # lookup (res_users.partner_id -> res_partner.name).
    outgoing, incoming = [], []
    for r in relationships:
        from_table, to_table = r["from_table"], r["to_table"]
        from_column, to_column = r["from_columns"][0], r["to_columns"][0]
        if from_table.lower() == own and to_table.lower() != own and has(to_table):
            outgoing.append(
                f"- {table['name']} reaches {column_name} through {to_table}: "
                f"JOIN {to_table} ON {to_table}.{to_column} = "
                f"{qualifier}.{from_column}, then use {to_table}.{column_name}.")
        elif (to_table.lower() == own and from_table.lower() != own and has(from_table)
              and len(referencing[from_column.lower()]) <= LINK_TABLE_COMMON_REFERENCE):
            incoming.append(
                f"- {table['name']} reaches {column_name} through {from_table}: "
                f"JOIN {from_table} ON {from_table}.{from_column} = "
                f"{qualifier}.{to_column}, then use {from_table}.{column_name}.")
    # A link the table's own note names comes first: res_users says "join
    # res_partner ON res_partner.id = res_users.partner_id", and Odoo Q65
    # and Q73 gave up on the name when res_partner was listed third.
    note = (table.get("description") or "").lower()

    def named_in_note(line):
        linked = line.split(" through ", 1)[1].split(":", 1)[0]
        return re.search(rf"\b{re.escape(linked.split('.')[-1].lower())}\b", note) is not None

    def linked_table(line):
        return line.split(" through ", 1)[1].split(":", 1)[0]

    ordered = list(dict.fromkeys(outgoing + incoming))
    ordered.sort(key=lambda line: not named_in_note(line))
    # One way to each table: Odoo Q65 got res_users -> res_partner twice
    # (partner_id, and res_partner.buyer_id), which crowded out a third.
    seen, lines = set(), []
    for line in ordered:
        if linked_table(line) not in seen:
            seen.add(linked_table(line))
            lines.append(line)
    return lines[:LINK_TABLE_SUGGESTIONS]


def _missing_column_lines(tree, by_reference, column_name, qualifier, noted):
    """The hint lines for one missing column. noted: names of tables whose
    note is already in the hint (updated)."""
    # Which table it was looked for in: its qualifier (column
    # sp.purchase_order_id), else how the SQL uses it, else every table.
    qualifiers = []
    if qualifier:
        qualifiers.append(qualifier.lower())
    else:
        qualifiers += [c.table.lower() for c in tree.find_all(exp.Column)
                       if c.name.lower() == column_name.lower() and c.table]

    targets = []
    for reference in dict.fromkeys(qualifiers):
        table = by_reference.get(reference)
        if table and all(table is not t for _, t in targets):
            targets.append((reference, table))
    if not targets:
        seen = []
        for reference, table in by_reference.items():
            if all(table is not t for t in seen):
                seen.append(table)
                targets.append((reference, table))

    def has_column(table, name):
        return any(c["name"].lower() == name.lower() for c in table["columns"])

    lines = []
    for reference, table in targets:
        name = table["name"]
        shown = f"{reference}.{column_name}" if reference != name.lower() else column_name
        lines.append(f"- {shown}: {name} has no column {column_name}.")
        similar = _similar_columns(column_name, table)
        if similar:
            lines.append(f"  Closest columns in {name}: "
                         + ", ".join(column for _, column in similar))
        else:
            lines.append(f"  {name} has no similar column.")
        note = " ".join((table.get("description") or "").split())
        if note and name not in noted:
            noted.add(name)
            if len(note) > MISSING_COLUMN_NOTE_CHARS:
                note = note[:MISSING_COLUMN_NOTE_CHARS - 3] + "..."
            lines.append(f"  About {name}: {note}")

    # Another table in the query that does have it (standard_price is on
    # product_product, not product_template).
    # Each table once: by_reference holds both its alias and its bare
    # name ("stateprovince (sp), stateprovince" before). The alias comes
    # first, so it is the one shown.
    elsewhere, listed = [], []
    for reference, table in by_reference.items():
        if any(table is t for _, t in targets) or any(table is t for t in listed):
            continue
        if has_column(table, column_name):
            listed.append(table)
            elsewhere.append(f"{table['name']} ({reference})"
                             if reference != table["name"].lower() else table["name"])
    if elsewhere:
        lines.append(f"- {column_name} is a column of: {', '.join(elsewhere)}")
    return lines


# ---------------------------------------------------------------------------
# Unknown columns, before the query runs
# ---------------------------------------------------------------------------
# The catalog holds every column of each discovered table except the role's
# denied ones, and by the time this runs prepare_sql() has stripped or
# blocked every denied column. So a column the SQL names that isn't in its
# catalog table doesn't exist (or the catalog is out of date - restart after
# a schema change). Catching it here saves a database round trip and sends
# the model straight to correction with missing_column_hint().
#
# It only ever errs towards running the query: anything it can't be sure
# of is left for the database to judge.
#   - a qualified column (t.col) is checked only when t is a catalog table;
#     an alias used for several tables in different subqueries passes if
#     any of them has the column
#   - an unqualified column is checked only when every row source in the
#     query is a catalog table (no derived tables, CTEs, functions or
#     undiscovered tables), and passes if any of them has it or it is an
#     output alias somewhere in the query (ORDER BY total)


class PlaceholderError(Exception):
    """The SQL has a parameter placeholder (%s, $1, ?, :name) where a
    value belongs. Nothing fills it in, so the query runs against the
    marker itself and matches nothing; the correction is told to write a
    complete query (placeholder_hint)."""

    def __init__(self, placeholders):
        self.placeholders = list(placeholders)
        super().__init__(
            "the query has a parameter placeholder ("
            + ", ".join(self.placeholders)
            + ") where a value belongs, but no value is supplied")


def find_placeholders(sql):
    """The parameter placeholders in the SQL (%s, $1, ?, :name), as
    written, in order; [] when there are none or the SQL can't be parsed.
    Text inside string literals ('%s%') isn't a placeholder."""
    try:
        tree = parse_single_sql(sql)
    except ValueError:
        return []
    found = []
    for node in tree.find_all(exp.Placeholder, exp.Parameter):
        text = node.sql(dialect=active_engine().dialect)
        if text not in found:
            found.append(text)
    return found


def placeholder_hint(placeholders):
    """The NO PARAMETERS block for correct_sql()."""
    return (
        "NO PARAMETERS\n"
        f"- The SQL has a placeholder ({', '.join(placeholders)}) where a value\n"
        "  belongs, but nothing fills it in: the query must be complete on\n"
        "  its own.\n"
        "- If the question names the value, write it in as a literal. If it\n"
        "  doesn't (\"a particular manager\", \"a given customer\"), don't\n"
        "  filter on it: list every match with that value as a column, e.g.\n"
        "  each employee with their manager's name.\n"
    )


class UnknownColumnError(Exception):
    """Columns the SQL names that aren't in the role's catalog (a list of
    (column, qualifier, table) from find_unknown_columns). str() is the
    engine's own "no such column" message for the first, so the
    correction step reads it like a database error; missing_column_hint()
    covers them all."""

    def __init__(self, unknown):
        self.unknown = list(unknown)
        column, qualifier, _ = self.unknown[0]
        super().__init__(active_engine().missing_column_message(column, qualifier))


def find_unknown_columns(sql, catalog):
    """
    [(column, qualifier, table name)] for every column the SQL names that
    its catalog table doesn't have, in order, each once. qualifier is the
    alias as written (None if unqualified); table is the catalog table's
    name, or None for an unqualified column. [] when all are known or the
    SQL can't be parsed. The database reports one missing column at a
    time; this finds them all, so one correction can fix them all.
    """
    try:
        tree = parse_single_sql(sql)
    except ValueError:
        return []

    # reference -> [catalog table]; references whose columns we can't know
    tables_for, other_sources = _tables_by_reference(tree, catalog)
    for node in tree.find_all(exp.Subquery, exp.CTE, exp.Unnest, exp.Lateral):
        if node.alias:
            other_sources.add(node.alias.lower())
    has_other = bool(other_sources) or any(
        isinstance(source, (exp.Subquery, exp.Unnest, exp.Lateral))
        for source in _row_sources(tree))

    output_names = {a.alias.lower() for a in tree.find_all(exp.Alias) if a.alias}
    for table_alias in tree.find_all(exp.TableAlias):
        output_names.update(c.name.lower() for c in table_alias.columns)

    def has(table, name):
        return any(c["name"].lower() == name for c in table["columns"])

    every_table = [t for bucket in tables_for.values() for t in bucket]

    unknown, seen = [], set()
    for column in tree.find_all(exp.Column):
        if isinstance(column.this, exp.Star) or not column.name:
            continue
        name = column.name.lower()
        if column.table:
            qualifier = column.table.lower()
            if qualifier in other_sources or qualifier not in tables_for:
                continue
            candidates = tables_for[qualifier]
            if any(has(t, name) for t in candidates):
                continue
            found = (column.name, column.table, candidates[0]["name"])
        else:
            if has_other or name in output_names or not every_table:
                continue
            if any(has(t, name) for t in every_table):
                continue
            found = (column.name, None, None)
        key = (found[0].lower(), (found[1] or "").lower())
        if key not in seen:
            seen.add(key)
            unknown.append(found)
    return unknown


def _row_sources(tree):
    """Every FROM / JOIN source in the query, at any depth."""
    for select in tree.find_all(exp.Select):
        from_clause = select.args.get("from_") or select.args.get("from")
        if from_clause:
            yield from_clause.this
        for join in select.args.get("joins") or []:
            yield join.this


# ---------------------------------------------------------------------------
# An unqualified column in a subquery that an outer table also has
# ---------------------------------------------------------------------------
# SQL binds an unqualified column to the NEAREST table that has it. In
#
#     SELECT * FROM res_partner
#     WHERE NOT EXISTS (SELECT 1 FROM res_company rc WHERE rc.partner_id = id)
#
# the model meant res_partner.id, but "id" is res_company.id, so the
# filter compares each company with itself and the query silently returns
# nothing. The database raises no error, so the correction step never
# ran; this check finds it before the query runs.

class AmbiguousColumnError(Exception):
    """Unqualified columns in a subquery that bind to the subquery's own
    table although an outer table has them too (a list of
    (column, inner table, outer table) from
    find_ambiguous_subquery_columns). The correction is told which
    table each one binds to and to qualify them all
    (ambiguous_column_hint)."""

    def __init__(self, found):
        self.found = list(found)
        column, inner, outer = self.found[0]
        super().__init__(
            f'column "{column}" in a subquery is not qualified: it refers to '
            f"{inner}.{column} (the subquery's table), not {outer}.{column} "
            "from the outer query")


def _own_catalog_tables(select, catalog):
    """[(reference, catalog table)] for the tables in this SELECT's own
    FROM / JOIN (not those of subqueries inside it). A source that isn't
    a catalog table (a subquery, a function) is returned with None, as
    its columns can't be known."""
    sources = []
    from_clause = select.args.get("from_") or select.args.get("from")
    if from_clause:
        sources.append(from_clause.this)
    sources.extend(join.this for join in select.args.get("joins") or [])

    found = []
    for source in sources:
        if isinstance(source, exp.Table) and isinstance(source.this, exp.Identifier):
            full = catalog.resolve_table_name(full_table_name(source.name, source.db))
            entry = catalog.tables.get(full) if full else None
            found.append(((source.alias_or_name or source.name), entry))
        else:
            found.append((source.alias_or_name or "", None))
    return found


def find_ambiguous_subquery_columns(sql, catalog):
    """
    [(column, inner table, outer table)] for each unqualified column in a
    subquery that is compared (=) with a column of the subquery's own
    tables, when the subquery's table has it AND a table in an enclosing
    query has it too - in order, each once. The database binds it to the
    inner table without complaint, so the comparison matches the
    subquery's table with itself (rc.partner_id = id is rc.partner_id =
    rc.id) when the outer table was meant, and the query silently
    returns the wrong rows. Tables are named as the SQL refers to them
    (alias or name). [] when there are none, or the SQL can't be parsed.

    Not flagged: a column only the outer table has (it binds outward, as
    intended); one not compared with an inner column (customer_id IN
    (SELECT customer_id FROM orders), WHERE state = 'sale' - the inner
    table is meant); a subquery reading a source whose columns can't be
    known (another subquery, a function), which could hide the column.
    """
    try:
        tree = parse_single_sql(sql)
    except ValueError:
        return []

    def has(entry, name):
        return entry is not None and any(
            c["name"].lower() == name for c in entry["columns"])

    found, seen = [], set()
    for select in tree.find_all(exp.Select):
        if select.parent_select is None:
            continue                          # the top-level query
        inner = _own_catalog_tables(select, catalog)
        if not inner or any(entry is None for _, entry in inner):
            continue
        for column in select.find_all(exp.Column):
            if column.table or column.parent_select is not select:
                continue
            if isinstance(column.this, exp.Star) or not column.name:
                continue
            name = column.name.lower()
            inner_ref = next((ref for ref, entry in inner if has(entry, name)), None)
            if inner_ref is None:
                continue
            if not _compared_with_inner_column(column, inner, has):
                continue
            outer_ref, outer = None, select.parent_select
            while outer is not None and outer_ref is None:
                outer_ref = next((ref for ref, entry in _own_catalog_tables(outer, catalog)
                                  if has(entry, name)), None)
                outer = outer.parent_select
            if outer_ref is None:
                continue
            key = (name, inner_ref.lower())
            if key not in seen:
                seen.add(key)
                found.append((column.name, inner_ref, outer_ref))
    return found


def _compared_with_inner_column(column, inner, has):
    """True when `column` is one side of an = whose other side is a column
    of the subquery's own tables: qualified with one of their references,
    or unqualified and found in one of them."""
    parent = column.parent
    if not isinstance(parent, exp.EQ):
        return False
    other = parent.expression if parent.this is column else parent.this
    if not isinstance(other, exp.Column) or not other.name:
        return False
    if other.table:
        return other.table.lower() in {ref.lower() for ref, _ in inner}
    return any(has(entry, other.name.lower()) for _, entry in inner)


def ambiguous_column_hint(found):
    """The UNQUALIFIED COLUMN IN A SUBQUERY block for correct_sql()."""
    lines = ["UNQUALIFIED COLUMN IN A SUBQUERY"]
    for column, inner, outer in found:
        lines.append(
            f"- {column} in the subquery means {inner}.{column}, not "
            f"{outer}.{column}: an unqualified column always refers to the "
            "nearest table that has it.")
    lines.append(
        "- Give every table an alias - the outer table too - and qualify\n"
        "  every column in the subquery, e.g.\n"
        "  FROM customers c WHERE EXISTS (SELECT 1 FROM orders o\n"
        "  WHERE o.customer_id = c.id).")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# A join on two columns that hold different kinds of id
# ---------------------------------------------------------------------------
# The database joins any two columns of compatible type, so
#
#     JOIN person.address a ON be.businessentityid = a.addressid
#
# runs and returns plausible numbers built from rows that have nothing to
# do with each other (AdventureWorks Q73: a correction "fixed" a missing
# column that way). The foreign keys say which columns hold the same kind
# of id: a column and the key it references, and everything that
# references that key (customer.personid, person.businessentityid,
# businessentityaddress.businessentityid ...). Two key columns compared
# with = that belong to different groups are flagged before the query
# runs, and the correction is told which columns do match.
#
# Like the column check, it only errs towards running the query: a column
# that isn't part of any foreign key, a comparison it can't tie to two
# catalog tables, or anything other than column = column is left alone.


class JoinMismatchError(Exception):
    """Columns compared with = that hold different kinds of id (a list of
    findings from find_mismatched_joins). The correction is told which
    columns each one does match (join_mismatch_hint)."""

    def __init__(self, found):
        self.found = list(found)
        first = self.found[0]
        super().__init__(
            f"{first['text']} compares {first['left']} with {first['right']}, "
            "which hold different kinds of id")


def _key_groups(catalog):
    """(table, column) -> group id, and group id -> sorted members, from
    the catalog's relationships (foreign keys and declared ones). Every
    column pair of a composite key is linked too."""
    parent = {}

    def find(node):
        parent.setdefault(node, node)
        while parent[node] != node:
            parent[node] = parent[parent[node]]
            node = parent[node]
        return node

    for relationship in catalog.foreign_keys:
        for from_column, to_column in zip(relationship["from_columns"],
                                          relationship["to_columns"]):
            a = (relationship["from_table"], from_column)
            b = (relationship["to_table"], to_column)
            parent[find(a)] = find(b)

    group_of, members = {}, {}
    for node in list(parent):
        root = find(node)
        key = (node[0].lower(), node[1].lower())
        group_of[key] = root
        members.setdefault(root, []).append(node)
    return group_of, {root: sorted(m) for root, m in members.items()}


def _key_references(catalog):
    """(table, column) -> set of (table, column) it references directly,
    lower case, from the catalog's relationships."""
    references = {}
    for relationship in catalog.foreign_keys:
        for from_column, to_column in zip(relationship["from_columns"],
                                          relationship["to_columns"]):
            a = (relationship["from_table"].lower(), from_column.lower())
            b = (relationship["to_table"].lower(), to_column.lower())
            references.setdefault(a, set()).add(b)
    return references


def _ancestors(node, references):
    """`node` and every column it reaches by following references."""
    seen, todo = set(), [node]
    while todo:
        current = todo.pop()
        if current not in seen:
            seen.add(current)
            todo.extend(references.get(current, ()))
    return seen


def same_kind_of_id(a, b, references):
    """
    True when key columns a and b (lower-case (table, column)) hold the
    same kind of id:
      - one leads to the other (orders.employee_id -> employees), or
      - one is a plain reference - no foreign key points at it - to
        something the other leads to: businessentityaddress
        .businessentityid references businessentity, which
        customer.personid reaches through person, so either fits it.
    Sharing only a distant ancestor is not enough: vendorid and
    salespersonid both end at businessentity, and person.businessentityid
    references it too, but a vendor is never a salesperson or a person.
    """
    up_a, up_b = _ancestors(a, references), _ancestors(b, references)
    if a in up_b or b in up_a:
        return True
    referenced = _referenced(references)
    if a not in referenced and references.get(a, set()) & up_b:
        return True
    return b not in referenced and bool(references.get(b, set()) & up_a)


def _referenced(references):
    """Every column some foreign key points at (taken as unique)."""
    return set().union(*references.values()) if references else set()


def _column_source(column, scope, scopes, catalog):
    """(catalog table name, column name) for a column of a real catalog
    table, or None when it can't be tied to exactly one."""
    found = _column_table(column, scope, scopes, catalog)
    return (found[1], column.name) if found else None


def _column_table(column, scope, scopes, catalog):
    """(table node, catalog table name) for a column of a real catalog
    table, or None when it can't be tied to exactly one."""
    if scope is None:
        return None
    if column.table:
        source = scopes.lookup(scope, column.table)
        candidates = [source] if isinstance(source, exp.Table) else []
    else:
        candidates = [s for s in scope.sources.values() if isinstance(s, exp.Table)]
    found = []
    for table in candidates:
        if id(table) in scopes.cte_refs or not isinstance(table.this, exp.Identifier):
            continue
        full = catalog.resolve_table_name(full_table_name(table.name, table.db))
        entry = catalog.tables.get(full) if full else None
        if entry and any(c["name"].lower() == column.name.lower() for c in entry["columns"]):
            found.append((table, full))
    return found[0] if len(found) == 1 else None


def find_mismatched_joins(sql, catalog):
    """
    [{"text", "left", "right", "left_matches", "right_matches"}] for each
    column = column comparison whose two columns both belong to a foreign
    key, but to different groups (see _key_groups) - in order, each once.
    left / right are "schema.table.column"; the *_matches list the other
    columns of the same group (only tables in the role's catalog: the
    relationships were filtered when the catalog was loaded). [] when
    there are none, or the SQL can't be parsed or analysed.
    """
    try:
        tree = parse_single_sql(sql)
    except ValueError:
        return []
    scopes = query_scopes(tree)
    if scopes is None:
        return []
    group_of, members = _key_groups(catalog)
    if not group_of:
        return []
    references = _key_references(catalog)

    def related(x, y):
        return same_kind_of_id((x[0].lower(), x[1].lower()),
                               (y[0].lower(), y[1].lower()), references)

    found, seen = [], set()
    for eq in tree.find_all(exp.EQ):
        left, right = eq.this, eq.expression
        if not (isinstance(left, exp.Column) and isinstance(right, exp.Column)):
            continue
        scope = scopes.scope_of(eq)
        a = _column_source(left, scope, scopes, catalog)
        b = _column_source(right, scope, scopes, catalog)
        if a is None or b is None:
            continue
        group_a = group_of.get((a[0].lower(), a[1].lower()))
        group_b = group_of.get((b[0].lower(), b[1].lower()))
        if group_a is None or group_b is None or group_a == group_b:
            continue
        key = frozenset((group_a, group_b))
        if key in seen:
            continue
        seen.add(key)

        def others(group, own):
            # Only columns that are this column's kind of id, not every
            # column that shares a distant ancestor (see same_kind_of_id).
            return [f"{t}.{c}" for t, c in members[group]
                    if (t.lower(), c.lower()) != (own[0].lower(), own[1].lower())
                    and related((t, c), own)]

        def instead(own, other):
            # Columns of this side's own table that ARE the other side's
            # kind of id: customer.customerid = bea.businessentityid ->
            # customer.personid / customer.storeid. The fix the model
            # needs is usually one of these, not a different table.
            return [f"{t}.{c}" for t, c in members[group_of[(other[0].lower(), other[1].lower())]]
                    if t.lower() == own[0].lower() and c.lower() != own[1].lower()
                    and related((t, c), other)]

        found.append({
            "text": eq.sql(dialect=active_engine().dialect),
            "left": f"{a[0]}.{a[1]}",
            "right": f"{b[0]}.{b[1]}",
            "left_matches": others(group_a, a),
            "right_matches": others(group_b, b),
            "left_instead": instead(a, b),
            "right_instead": instead(b, a),
        })
    return found


# Most matching columns named per side in the hint.
JOIN_HINT_MATCHES = 8


def join_mismatch_hint(found):
    """The JOIN ON UNRELATED COLUMNS block for correct_sql()."""
    lines = ["JOIN ON UNRELATED COLUMNS"]
    for f in found:
        lines.append(f"- {f['text']}: {f['left']} and {f['right']} are different "
                     "kinds of id, so this pairs rows that have nothing to do with "
                     "each other.")
        for own, other, columns in ((f["left"], f["right"], f.get("left_instead")),
                                    (f["right"], f["left"], f.get("right_instead"))):
            if columns:
                lines.append(f"  Use {' or '.join(columns)} instead of {own}: "
                             f"that is the same kind of id as {other}. (A column "
                             "that can be empty covers only some rows - join "
                             "each one that applies.)")
        for side, matches in ((f["left"], f["left_matches"]),
                              (f["right"], f["right_matches"])):
            if matches:
                shown = ", ".join(matches[:JOIN_HINT_MATCHES])
                more = " ..." if len(matches) > JOIN_HINT_MATCHES else ""
                lines.append(f"  {side} matches: {shown}{more}")
    lines.append("Join on columns that match - often through a table that links "
                 "the two (it has a column matching each side).")
    return "\n".join(lines) + "\n"

# ---------------------------------------------------------------------------
# Totals multiplied by the joins (fan-out)
# ---------------------------------------------------------------------------
# A table joined to two others that each have many rows for one of its rows
# (product -> purchase order lines and product -> sales order lines) pairs
# every row of one with every row of the other. The query runs, and SUM,
# COUNT and AVG come out too big (AdventureWorks Q105: 13.7 billion of
# purchases for Accessories). Flagged before the query runs when the same
# SELECT aggregates; the correction is told to total each table first.
#
# Errs towards running the query: only joins on foreign keys count, a
# column referenced by a foreign key is taken as unique (the "one" side),
# and MIN, MAX and COUNT(DISTINCT ...) are left alone.


class FanOutError(Exception):
    """Aggregates over a table joined to two one-to-many tables (a list of
    findings from find_fan_out; the hint is fan_out_hint)."""

    def __init__(self, found):
        self.found = list(found)
        first = self.found[0]
        super().__init__(
            f"{first['parent']} is joined to {' and '.join(first['children'])}, "
            "which each have many rows per row of it")


def _multiplying_aggregate(select, scope, scopes):
    """The first SUM / AVG / COUNT (not COUNT(DISTINCT ...)) of this
    SELECT itself, as SQL, or None."""
    for node in select.find_all(exp.Sum, exp.Avg, exp.Count):
        if scopes.scope_of(node) is not scope:
            continue
        if isinstance(node, exp.Count) and isinstance(node.this, exp.Distinct):
            continue
        return node.sql(dialect=active_engine().dialect)
    return None


def find_fan_out(sql, catalog):
    """
    [{"parent", "children", "aggregate"}] for each SELECT that aggregates
    and joins one table to two or more tables on the many side of a
    foreign key to it (or two such tables to each other on the key they
    share). parent / children are catalog table names. [] when there are
    none, or the SQL can't be parsed or analysed.
    """
    try:
        tree = parse_single_sql(sql)
    except ValueError:
        return []
    scopes = query_scopes(tree)
    if scopes is None:
        return []
    references = _key_references(catalog)
    if not references:
        return []
    referenced = _referenced(references)

    def many(key):
        return key in references and key not in referenced

    found = []
    for scope in scopes.scopes:
        select = scope.expression
        if not isinstance(select, exp.Select):
            continue
        aggregate = _multiplying_aggregate(select, scope, scopes)
        if aggregate is None:
            continue
        children, names, links = {}, {}, {}
        for eq in select.find_all(exp.EQ):
            if scopes.scope_of(eq) is not scope:
                continue
            left, right = eq.this, eq.expression
            if not (isinstance(left, exp.Column) and isinstance(right, exp.Column)):
                continue
            a = _column_table(left, scope, scopes, catalog)
            b = _column_table(right, scope, scopes, catalog)
            if a is None or b is None or a[0] is b[0]:
                continue
            key_a = (a[1].lower(), left.name.lower())
            key_b = (b[1].lower(), right.name.lower())
            names[id(a[0])], names[id(b[0])] = a[1], b[1]
            links.setdefault(id(a[0]), set()).add(id(b[0]))
            links.setdefault(id(b[0]), set()).add(id(a[0]))
            if many(key_a) and many(key_b):
                shared = _ancestors(key_a, references) & _ancestors(key_b, references)
                if shared and same_kind_of_id(key_a, key_b, references):
                    parent = ("shared", min(shared))
                    names[parent] = min(shared)[0]
                    children.setdefault(parent, set()).update((id(a[0]), id(b[0])))
            elif many(key_a) and key_b in _ancestors(key_a, references):
                children.setdefault(id(b[0]), set()).add(id(a[0]))
            elif many(key_b) and key_a in _ancestors(key_b, references):
                children.setdefault(id(a[0]), set()).add(id(b[0]))
        grouped = _grouped_tables(select, scope, scopes, catalog)
        for parent, kids in children.items():
            # A branch the GROUP BY goes through is a breakdown, not a
            # multiplier: grouped by vendor, product -> productvendor has
            # one row per product in each group.
            kids = {k for k in kids
                    if not (_reachable(k, links, avoid=parent) & grouped)}
            if len(kids) >= 2:
                found.append({
                    "parent": names[parent],
                    "children": sorted(names[k] for k in kids),
                    "aggregate": aggregate,
                })
                break
    return found


def _reachable(start, links, avoid):
    """Table nodes joined to `start`, directly or not, without passing
    through `avoid`."""
    seen, todo = set(), [start]
    while todo:
        node = todo.pop()
        if node in seen or node == avoid:
            continue
        seen.add(node)
        todo.extend(links.get(node, ()))
    return seen


def _grouped_tables(select, scope, scopes, catalog):
    """ids of the table nodes whose columns the SELECT groups by
    (GROUP BY 1 and GROUP BY <alias> follow the SELECT list)."""
    group = select.args.get("group")
    if not group:
        return set()
    projections = {p.alias_or_name.lower(): p for p in select.expressions}
    tables = set()
    for item in group.expressions:
        if isinstance(item, exp.Literal) and item.is_int:
            index = int(item.this) - 1
            if 0 <= index < len(select.expressions):
                item = select.expressions[index]
        elif (isinstance(item, exp.Column) and not item.table
              and item.name.lower() in projections):
            item = projections[item.name.lower()]
        for column in item.find_all(exp.Column):
            found = _column_table(column, scope, scopes, catalog)
            if found:
                tables.add(id(found[0]))
    return tables


def fan_out_hint(found):
    """The TOTALS MULTIPLIED BY THE JOINS block for correct_sql()."""
    lines = ["TOTALS MULTIPLIED BY THE JOINS"]
    for f in found:
        lines.append(
            f"- {f['parent']} is joined to {' and '.join(f['children'])}, which "
            f"each have many rows for one {f['parent']} row. Every row of one is "
            f"repeated for every row of the other, so {f['aggregate']} comes out "
            "too big.")
    lines.append("Total each of those tables on its own first - in a WITH query or "
                 "a subquery in FROM, grouped by the key it joins on - then join "
                 "the totals.")
    return "\n".join(lines) + "\n"
