# Copyright (c) 2026 Brad Long
# Author: Brad Long
#
# SQL policy for model-generated queries: parse, check structure (one
# read-only SELECT), check authorisation (tables and columns against the
# SecurityContext), strip restricted columns from the SELECT list, expand
# SELECT * to authorised columns, and add the row limit.
#
# Every failure is a Reason: the message as text, plus a stable code (and,
# for an unauthorised table, the table) so callers decide what to do
# without matching on the wording.

import re
from dataclasses import dataclass, field
from functools import lru_cache

import sqlglot
from sqlglot import exp
from sqlglot.optimizer.scope import Scope, ScopeType, traverse_scope
from sqlglot.transforms import eliminate_qualify

from sqlagent.controls.security_utils import (
    contains_case_insensitive,
    full_table_name,
    get_denied_columns,
    ident,
    is_authorized_table,
)
from sqlagent.execution.engines import active_dialect, active_engine
from sqlagent.settings import get_settings


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

# LIMIT added to queries that have none (config/settings/query.yaml).
MAX_ROWS = get_settings().query.max_rows

_ANSI_ESCAPE = re.compile(r"\x1b\[[0-9;]*m")


# ---------------------------------------------------------------------------
# Failure reasons
# ---------------------------------------------------------------------------

# Reason codes. messages.block_rule() maps them to the user-facing rule.
UNPARSEABLE = "unparseable"
SINGLE_STATEMENT = "single_statement"
READ_ONLY = "read_only"
TABLE_NOT_AUTHORISED = "table_not_authorised"
COLUMN_NOT_AUTHORISED = "column_not_authorised"
# A reference the query itself doesn't define: an alias that isn't in
# FROM / JOIN, a column a subquery or WITH query doesn't output, a WITH
# query named like a table. A mistake in the SQL, not a security decision:
# it gets one rewrite, and is reported as an error if that fails too.
UNRESOLVED = "unresolved_reference"
POLICY = "policy"


class Reason(str):
    """
    Why a query was stopped. A str (the message for the log), plus
    `code` (one of the codes above) and, for TABLE_NOT_AUTHORISED, the
    `table` as the query wrote it.
    """

    def __new__(cls, text, code=POLICY, table=None):
        reason = super().__new__(cls, text)
        reason.code = code
        reason.table = table
        return reason


class SqlPolicyError(ValueError):
    """The SQL could not be parsed as exactly one statement; `reason` says
    which (UNPARSEABLE or SINGLE_STATEMENT)."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def reason_of(ex):
    """The Reason carried by an exception from this module (a plain
    ValueError becomes a POLICY reason)."""
    return getattr(ex, "reason", None) or Reason(str(ex))


# ---------------------------------------------------------------------------
# SQL parsing and structural safety
# ---------------------------------------------------------------------------

def parse_statements(sql, dialect):
    """
    sqlglot.parse() without the empty statements it reports for stray
    semicolons: "SELECT 1;;" gives a None, and a comment after the last
    semicolon ("SELECT 1; -- note") gives a comment-only Semicolon. Models
    often end a query with a comment like that, and it isn't a second
    statement. Anything with content still counts.
    """
    return [
        statement for statement in sqlglot.parse(sql, read=dialect)
        if statement is not None and not isinstance(statement, exp.Semicolon)
    ]


def parse_single_sql(sql):
    """
    Parse SQL and require exactly one statement. Raises SqlPolicyError.

    SQL is parsed structurally rather than inspected using
    keyword/string matching.
    """
    try:
        statements = parse_statements(sql, active_dialect())
    except Exception as ex:
        # sqlglot underlines the bad token with terminal colour codes,
        # which show up as "←[4m" in a Windows console and in logs.
        message = _ANSI_ESCAPE.sub("", str(ex))
        raise SqlPolicyError(Reason(f"SQL could not be parsed: {message}",
                                    UNPARSEABLE)) from ex

    if len(statements) != 1:
        raise SqlPolicyError(Reason("Exactly one SQL statement is permitted.",
                                    SINGLE_STATEMENT))

    return statements[0]


def is_read_only_select(tree):
    """
    True only for a SELECT, or a UNION / UNION ALL of SELECTs (sqlglot's
    compound query expression, also read-only).
    """
    return isinstance(tree, (exp.Select, exp.Union))


def _union_selects(tree):
    """The SELECT branches of a UNION (nested UNIONs flattened), or
    [tree] for a plain SELECT."""
    if isinstance(tree, exp.Union):
        return _union_selects(tree.this) + _union_selects(tree.expression)
    return [tree]


# Node types that must never appear ANYWHERE in the tree, not just at the
# top level. Postgres executes data-modifying CTEs even when nothing
# references them, e.g.
#     WITH x AS (DELETE FROM orders RETURNING 1) SELECT 1
# parses as a plain SELECT, so a top-level check alone isn't enough.
# (Looked up by name so this works across sqlglot versions.)
_FORBIDDEN_NODES = tuple(
    getattr(exp, name)
    for name in (
        "Insert", "Update", "Delete", "Merge",
        "Create", "Drop", "Alter", "AlterTable", "TruncateTable",
        "Copy", "Command",
        "Lock",  # SELECT ... FOR UPDATE / FOR SHARE
        "NextValueFor",  # T-SQL NEXT VALUE FOR advances a sequence
    )
    if hasattr(exp, name)
)

# Functions that reach outside the database the agent is connected to
# (another server, a file, an OLE DB/ODBC source). Checked by name
# anywhere in the tree. SQL Server's "Ad Hoc Distributed Queries" option
# should also stay off; this does not rely on it.
_EXTERNAL_DATA_FUNCTIONS = {
    "openrowset", "openquery", "opendatasource", "openxml",
}


def _check_table_references(tree):
    """
    Every table reference must be a plain [schema.]table in the connected
    database. Rejected:

      - a database or server prefix (OtherDb.dbo.Customers,
        LinkedServer.OtherDb.dbo.Customers): authorisation works on
        schema.table, so the prefix would otherwise be ignored and
        OtherDb.dbo.Customers checked as if it were dbo.Customers;
      - a function in place of a table (OPENROWSET(...),
        dbo.SomeFunction(...), generate_series(...)): it isn't a table
        the security policy can authorise.
    """
    for table in tree.find_all(exp.Table):
        if table.catalog:
            return False, Reason(
                "Cross-database and linked-server references are not permitted.")
        if not isinstance(table.this, exp.Identifier):
            return False, Reason("Only tables and views can be queried, not functions.")
    return True, None


def _check_external_data(tree):
    for func in tree.find_all(exp.Func):
        name = (func.name if isinstance(func, exp.Anonymous) else func.sql_name())
        if name and name.lower() in _EXTERNAL_DATA_FUNCTIONS:
            return False, Reason("External data sources are not permitted.")
    return True, None


def validate_sql_structure(tree):
    """
    Validate structural SQL safety.

    This deliberately uses the parsed SQL AST rather than searching
    for dangerous words in the SQL text.
    """
    if not is_read_only_select(tree):
        return False, Reason("Only read-only SELECT queries are permitted.", READ_ONLY)

    # Data-modifying statements nested inside a SELECT (e.g. in a CTE).
    if _FORBIDDEN_NODES and tree.find(*_FORBIDDEN_NODES):
        return False, Reason(
            "Only read-only queries are permitted: "
            "data-modifying operations are not allowed.", READ_ONLY)

    # SELECT INTO creates a table and therefore isn't read-only.
    if tree.find(exp.Into):
        return False, Reason("SELECT INTO is not permitted.", READ_ONLY)

    allowed, reason = _check_external_data(tree)
    if not allowed:
        return False, reason

    allowed, reason = _check_table_references(tree)
    if not allowed:
        return False, reason

    return True, None


def is_safe_sql(sql):
    """
    Structural SQL safety check.

    This is intentionally independent of table/column authorisation.
    Authorisation is performed separately by is_authorized_sql().
    """
    try:
        tree = parse_single_sql(sql)
    except SqlPolicyError:
        return False

    allowed, _ = validate_sql_structure(tree)
    return allowed


# ---------------------------------------------------------------------------
# Query scopes: what each name in the query refers to
# ---------------------------------------------------------------------------
# A query can read four kinds of row source: a real table or view, a
# subquery in FROM / JOIN (a derived table), a WITH query (CTE), and
# anything else (a table function, VALUES). sqlglot's scope analysis
# says which one every name refers to, at every level of nesting, by the
# same rules the database uses: a WITH query is visible inside the query
# that defines it (and to later WITH queries), and an unqualified name
# that matches a visible WITH query means that WITH query, not a table.
#
# That is what lets derived tables and WITH queries be checked rather
# than rejected. Each one is a SELECT of its own, so its columns are
# checked against ITS sources like any other SELECT; a reference to one
# from outside (d.total) only has to be one of the columns it outputs.
# A restricted column can't be laundered through one - renamed
# (SELECT c.fax AS f ...) or wrapped (SELECT * FROM (SELECT ...)) -
# because it is checked where it is read from the real table, and a *
# is expanded innermost first, to authorised columns only.


class _QueryScopes:
    """
    The scopes of a parsed query (sqlglot traverse_scope: innermost
    first), and which exp.Table nodes are references to a WITH query
    rather than to a real table. Raises if the query can't be analysed;
    callers fail closed.
    """

    def __init__(self, tree):
        self.scopes = traverse_scope(tree)
        self._by_node = {id(scope.expression): scope for scope in self.scopes}
        self.cte_refs = set()
        for scope in self.scopes:
            for table in scope.tables:
                source = self.source_in(scope, table.alias_or_name)
                if (isinstance(source, Scope) and source.is_cte
                        and not table.db and not table.catalog
                        and isinstance(table.this, exp.Identifier)
                        and (_cte_name(source) or "").lower() == table.name.lower()):
                    self.cte_refs.add(id(table))

    def scope_of(self, node):
        """The innermost scope whose SELECT (or UNION) contains `node`."""
        while node is not None:
            scope = self._by_node.get(id(node))
            if scope is not None:
                return scope
            node = node.parent
        return None

    @staticmethod
    def source_in(scope, name):
        """What `name` refers to in this scope alone: an exp.Table, a
        Scope (derived table, WITH query, table function), or None."""
        wanted = (name or "").lower()
        return next((source for key, source in scope.sources.items()
                     if key.lower() == wanted), None)

    def lookup(self, scope, name):
        """What `name` refers to from `scope`, looking outwards through
        the enclosing queries (a correlated subquery sees the outer
        query's tables). None when nothing in the query defines it."""
        while scope is not None:
            source = self.source_in(scope, name)
            if source is not None:
                return source
            scope = scope.parent
        return None

    def visible_sources(self, scope):
        """Every source name visible from `scope` -> its source."""
        found = {}
        while scope is not None:
            for key, source in scope.sources.items():
                found.setdefault(key.lower(), source)
            scope = scope.parent
        return found


def query_scopes(tree):
    """The _QueryScopes of a parsed query, or None when it can't be
    analysed. For diagnostics, which skip what they can't resolve; the
    policy itself fails closed instead."""
    try:
        return _QueryScopes(tree)
    except Exception:
        return None


def _holder(scope):
    """The node that names a scope's query: the exp.CTE or exp.Subquery
    around it. (For a recursive WITH query's reference to itself, sqlglot's
    scope is the first branch of the UNION, so UNIONs are stepped over.)"""
    node = scope.expression.parent
    while isinstance(node, exp.Union):
        node = node.parent
    return node


def _cte_name(scope):
    """The name a WITH query is defined under."""
    node = _holder(scope)
    return node.alias if isinstance(node, exp.CTE) else None


def _first_select(expression):
    """The SELECT whose list names a query's output columns (the first
    branch of a UNION)."""
    while isinstance(expression, exp.Union):
        expression = expression.this
    return expression if isinstance(expression, exp.Select) else None


def output_columns(scope):
    """
    The column names a derived table or WITH query outputs, as written,
    in order: its column list when it has one (WITH x(a, b) AS ...,
    (...) AS d(a, b)), otherwise its SELECT list (the first branch of a
    UNION). None when they can't be known: a * still to be expanded, or
    a source that isn't a query (a table function, VALUES).
    """
    if scope.is_udtf:
        return None
    holder = _holder(scope)
    alias = holder.args.get("alias") if isinstance(holder, (exp.Subquery, exp.CTE)) else None
    if alias is not None and alias.columns:
        return [column.name for column in alias.columns]
    select = _first_select(scope.expression)
    if select is None:
        return None
    names = []
    for projection in select.expressions:
        if isinstance(projection, exp.Star) or (
                isinstance(projection, exp.Column) and isinstance(projection.this, exp.Star)):
            return None
        names.append(projection.alias_or_name)
    return names


def _check_duplicate_aliases(scopes):
    """
    The same name for two sources in one FROM / JOIN list (JOIN
    sales.salesperson sp ... JOIN person.stateprovince sp): the database
    refuses it, and which table each sp.x meant can't be known, so it is
    sent back for a rewrite rather than to the database.
    """
    for scope in scopes.scopes:
        select = scope.expression
        if not isinstance(select, exp.Select):
            continue
        from_clause = select.args.get("from_") or select.args.get("from")
        nodes = [from_clause.this] if from_clause else []
        nodes += [join.this for join in select.args.get("joins") or []]
        seen = set()
        for node in nodes:
            name = (node.alias_or_name or "").lower()
            if not name:
                continue
            if name in seen:
                return Reason(
                    f"The name '{node.alias_or_name}' is used for two tables in "
                    "the same FROM / JOIN; give each its own alias.", UNRESOLVED)
            seen.add(name)
    return None


def _check_join_order(scopes):
    """
    An ON clause that uses an alias joined further down the same FROM /
    JOIN list (JOIN stock_move sm ON sm.purchase_line_id = pol.id JOIN
    purchase_order_line pol ...): the database refuses it ("missing
    FROM-clause entry"), so it is sent back for a rewrite instead - before
    the database, where an error would end the request. An alias of an
    enclosing query is fine (a correlated subquery).
    """
    for scope in scopes.scopes:
        select = scope.expression
        if not isinstance(select, exp.Select):
            continue
        from_clause = select.args.get("from_") or select.args.get("from")
        joins = select.args.get("joins") or []
        nodes = ([from_clause.this] if from_clause else []) + [j.this for j in joins]
        names = [(node.alias_or_name or "").lower() for node in nodes]
        offset = len(nodes) - len(joins)
        for index, join in enumerate(joins):
            on = join.args.get("on")
            if on is None:
                continue
            later = dict(zip(names[offset + index + 1:], nodes[offset + index + 1:]))
            for column in on.find_all(exp.Column):
                qualifier = (column.table or "").lower()
                if qualifier not in later or scopes.scope_of(column) is not scope:
                    continue
                return Reason(
                    f"'{column.table}' is used in the ON of JOIN "
                    f"{_join_label(join.this)} before it is joined (JOIN "
                    f"{_join_label(later[qualifier])} comes later); put that JOIN "
                    "above the one that uses it.", UNRESOLVED)
    return None


def _join_label(node):
    """stock_move sm for a table with an alias, else the name or alias."""
    if isinstance(node, exp.Table) and node.alias:
        return f"{node.name} {node.alias}"
    return node.alias_or_name


def _check_cte_names(tree, security, catalog):
    """
    A WITH query may not share its name with a table the role can see.
    The database would read the WITH query, but the name invites mistakes
    (by the model, or by a later check that reads the name as the table),
    so it is sent back for a rewrite. Only the role's own tables are
    compared, so the answer never says whether a hidden table exists.
    """
    visible = {name.split(".")[-1].lower() for name in security.tables}
    if catalog is not None:
        visible |= {name.split(".")[-1].lower() for name in catalog.tables}
    for cte in tree.find_all(exp.CTE):
        name = (cte.alias or "").lower()
        if name in visible:
            return Reason(
                f"WITH query '{cte.alias}' has the same name as a table; "
                "give it a name of its own.", UNRESOLVED)
    return None


# ---------------------------------------------------------------------------
# SQL authorisation
# ---------------------------------------------------------------------------

def build_table_alias_map(tree, security, cte_refs=()):
    """
    Build a case-insensitive mapping of SQL table names and aliases
    to authorised physical table names. References to WITH queries
    (cte_refs: ids of their exp.Table nodes, see _QueryScopes) are not
    tables and are skipped; every other table must be authorised.
    """
    table_aliases = {}

    for table in tree.find_all(exp.Table):
        if id(table) in cte_refs:
            continue

        schema_name = table.db
        table_name = table.name

        if not table_name:
            return None, Reason("A referenced table could not be determined.")

        full_name = full_table_name(table_name, schema_name)

        if not is_authorized_table(security, full_name):
            return None, Reason(f"Table '{full_name}' is not authorised.",
                                TABLE_NOT_AUTHORISED, table=full_name)

        table_aliases[table_name.lower()] = full_name

        if table.alias:
            table_aliases[table.alias.lower()] = full_name

    return table_aliases, None


def _is_real_column(name, table_aliases, catalog, derived_outputs=()):
    """True when `name` is a column of one of the referenced tables in the
    role's catalog, or an output of a derived table / WITH query in
    view. None for the catalog means unknown (False) for real tables."""
    wanted = name.lower()
    if any(o.lower() == wanted for o in derived_outputs):
        return True
    if catalog is None:
        return False
    return any(
        contains_case_insensitive(get_authorized_columns(catalog, table), name)
        for table in set(table_aliases.values())
    )


def validate_columns(tree, table_aliases, security, catalog=None,
                     scopes=None, strict=True):
    """
    Validate every column reference against the SecurityContext.

    A qualified column (c.phone) is resolved to what its qualifier means
    where it is written (see _QueryScopes):
      - a real table: the column must not be denied on that table;
      - a derived table or WITH query: it must be one of the columns that
        query outputs - its own columns are checked where it reads them;
      - nothing: the query doesn't define the qualifier (UNRESOLVED).
    With strict=False, a reference to a derived table whose * hasn't been
    expanded yet passes; prepare_sql() checks the final text strictly.

    Unqualified columns are checked conservatively against every real
    table the query reads that has a matching denied column. `catalog`
    (the role's SchemaCatalog), when given, tells a real column apart
    from a whole-row reference that happens to share its name.
    """
    if scopes is None:
        try:
            scopes = _QueryScopes(tree)
        except Exception as ex:
            return False, Reason(f"The query's structure could not be analysed: {ex}")

    for column in tree.find_all(exp.Column):
        column_name = column.name
        scope = scopes.scope_of(column)
        visible = scopes.visible_sources(scope) if scope is not None else {}
        derived_outputs = [
            name for source in visible.values()
            if isinstance(source, Scope)
            for name in (output_columns(source) or [])
        ]

        # Whole-row references return every column of a table as a single
        # value, bypassing per-column checks and the result policy (which
        # strips restricted columns by key name):
        #     SELECT e FROM employees e
        #     SELECT row_to_json(e) / to_jsonb(e.*) FROM employees e
        #     SELECT (e).home_phone FROM employees e
        # PostgreSQL resolves a bare name as a column first, so a name that
        # is also a column of a referenced table (customers.region beside
        # the region table) is a column, not a whole row. A derived table
        # or WITH query is treated the same way.
        if (not column.table
                and (column_name.lower() in table_aliases or column_name.lower() in visible)
                and not _is_real_column(column_name, table_aliases, catalog, derived_outputs)):
            return False, Reason("Whole-row table references are not permitted.")

        if isinstance(column.this, exp.Star) and column.find_ancestor(exp.Func):
            return False, Reason("Whole-row table references are not permitted.")

        if not column_name:
            return False, Reason("Unable to determine a referenced column.")

        table_reference = column.table

        if table_reference:
            source = scopes.lookup(scope, table_reference) if scope is not None else None

            if isinstance(source, Scope):
                if source.is_udtf:
                    # LATERAL, VALUES, a table function: what it reads
                    # isn't checked here, so it is refused - as a query
                    # shape to rewrite, not a security block.
                    return False, Reason(
                        "Only tables, views, subqueries and WITH queries can be "
                        f"read ('{table_reference}' is none of these; LATERAL and "
                        "VALUES aren't supported).", UNRESOLVED)
                if isinstance(column.this, exp.Star):
                    continue          # d.* - expanded from output_columns()
                outputs = output_columns(source)
                if outputs is None:
                    if strict:
                        return False, Reason(
                            f"The columns of '{table_reference}' can't be determined; "
                            "list them in its SELECT.", UNRESOLVED)
                    continue
                if not contains_case_insensitive(outputs, column_name):
                    return False, Reason(
                        f"'{table_reference}' has no column '{column_name}' "
                        f"(it has: {', '.join(outputs)}).", UNRESOLVED)
                continue

            if source is None and table_reference.lower() not in table_aliases:
                return False, Reason(
                    f"Unable to determine table for "
                    f"column '{table_reference}.{column_name}': "
                    f"'{table_reference}' is not a table or alias in the query.",
                    UNRESOLVED)

        denied_table = _table_denying_column(column, table_aliases, security, scopes, scope)

        if denied_table:
            return False, Reason(
                f"Column '{denied_table}.{column_name}' is not authorised.",
                COLUMN_NOT_AUTHORISED)

    return True, None


def _table_denying_column(column, table_aliases, security, scopes=None, scope=None):
    """
    The referenced table on which this column is denied, or None.

    A qualified column (c.phone) is checked against its own table; an
    unqualified one (phone) conservatively against every referenced
    table. Shared by validate_columns() and strip_denied_projection_tree().
    """
    name = column.name
    if not name:
        return None

    if column.table:
        full_table = None
        source = scopes.lookup(scope, column.table) if scopes and scope else None
        if isinstance(source, exp.Table):
            full_table = full_table_name(source.name, source.db)
        elif source is None:
            full_table = table_aliases.get(column.table.lower())
        tables = [full_table] if full_table else []
    else:
        tables = set(table_aliases.values())

    return next(
        (
            t for t in tables
            if contains_case_insensitive(get_denied_columns(security, t), name)
        ),
        None,
    )


def is_authorized_sql(sql, security, catalog=None):
    """
    The complete security validation for model-generated SQL. Returns
    (allowed, reason), reason a Reason.

    Policy:
      - exactly one statement
      - SELECT only
      - SELECT INTO denied
      - every referenced table must be authorised
      - explicitly referenced restricted columns are denied
      - unqualified restricted columns are denied conservatively
      - every reference must resolve: a column of a derived table or
        WITH query must be one it outputs
    """
    try:
        tree = parse_single_sql(sql)
    except SqlPolicyError as ex:
        return False, ex.reason

    return validate_tree(tree, security, catalog)


def validate_tree(tree, security, catalog=None, strict=True):
    """
    is_authorized_sql() for an already-parsed statement: structure, then
    tables, then columns. Returns (allowed, reason). strict: see
    validate_columns().
    """
    allowed, reason = validate_sql_structure(tree)
    if not allowed:
        return False, reason

    try:
        scopes = _QueryScopes(tree)
    except Exception as ex:
        # Fail closed: what a name refers to can't be worked out.
        return False, Reason(f"The query's structure could not be analysed: {ex}")

    reason = (_check_cte_names(tree, security, catalog)
              or _check_duplicate_aliases(scopes)
              or _check_join_order(scopes))
    if reason:
        return False, reason

    table_aliases, reason = build_table_alias_map(tree, security, scopes.cte_refs)
    if reason:
        return False, reason

    allowed, reason = validate_columns(tree, table_aliases, security, catalog,
                                       scopes=scopes, strict=strict)
    if not allowed:
        return False, reason

    return True, None


# ---------------------------------------------------------------------------
# SELECT * rewriting
# ---------------------------------------------------------------------------


def _select_sources(select, scope=None, scopes=None):
    """
    The row sources this SELECT reads directly - its FROM and JOINs, in
    order - as (sources, other). sources: {"reference", "columns"} for
    each source whose columns are known: a real table ("full_table") or
    a derived table / WITH query ("outputs", its output_columns()).
    other: the references of anything else (a table function, a derived
    table whose columns can't be known), which a * can't expand.

    Tables inside subqueries (WHERE EXISTS (...), a scalar subquery, a
    derived table's own FROM) are not this SELECT's sources: a * here
    must not expand to their columns.
    """
    from_clause = select.args.get("from_") or select.args.get("from")
    nodes = [from_clause.this] if from_clause else []
    nodes += [join.this for join in select.args.get("joins") or []]
    cte_refs = scopes.cte_refs if scopes is not None else set()

    sources, other = [], []
    for node in nodes:
        if (isinstance(node, exp.Table) and isinstance(node.this, exp.Identifier)
                and id(node) not in cte_refs):
            sources.append({
                "full_table": full_table_name(node.name, node.db),
                "reference": node.alias or node.name,
            })
            continue
        reference = node.alias_or_name
        source = scopes.source_in(scope, reference) if scopes and scope and reference else None
        outputs = output_columns(source) if isinstance(source, Scope) else None
        if (outputs and all(outputs)
                and len({o.lower() for o in outputs}) == len(outputs)):
            sources.append({"outputs": outputs, "reference": reference})
        else:
            other.append(reference or node.sql())
    return sources, other


def _authorised_columns_of(full_table, reference, security, catalog):
    """Column references (reference.column) for every column of
    `full_table` the role may see, in catalog order."""
    denied_columns = get_denied_columns(security, full_table)
    return [
        exp.Column(this=ident(column_name), table=ident(reference))
        for column_name in get_authorized_columns(catalog, full_table)
        if not contains_case_insensitive(denied_columns, column_name)
    ]


def _columns_of(source, security, catalog):
    """The column references a * expands to for one source."""
    if "full_table" in source:
        return _authorised_columns_of(source["full_table"], source["reference"],
                                      security, catalog)
    # A derived table / WITH query: its outputs, already checked (and its
    # own * expanded) where it is defined.
    return [exp.Column(this=ident(name), table=ident(source["reference"]))
            for name in source["outputs"]]


# Scopes whose SELECT list is a result: the query itself, each branch of
# a UNION, a derived table, a WITH query. A * in a subquery in WHERE or
# SELECT (EXISTS (SELECT * ...)) is left as written.
_EXPANDED_SCOPES = (ScopeType.ROOT, ScopeType.UNION, ScopeType.DERIVED_TABLE,
                    ScopeType.CTE)


def rewrite_select_stars_tree(tree, security, catalog):
    """
    Replace SELECT * and SELECT alias.* with the authorised columns, in
    place; restricted columns are left out. Each branch of a UNION, each
    derived table and each WITH query is rewritten the same way,
    innermost first, so a * over a derived table or WITH query expands to
    the (already authorised) columns it outputs.

    Only the sources a SELECT reads directly (FROM and JOINs) are
    expanded; tables in subqueries are not. Raises ValueError for an
    alias.* whose source can't be determined, and for a * over a source
    whose columns can't be known (a table function, VALUES, a subquery
    with unnamed or repeated columns).
    """
    try:
        scopes = _QueryScopes(tree)
    except Exception as ex:
        raise ValueError(f"The query's structure could not be analysed: {ex}") from ex

    for scope in scopes.scopes:      # innermost first
        select = scope.expression
        if isinstance(select, exp.Select) and scope.scope_type in _EXPANDED_SCOPES:
            _rewrite_select_stars(select, security, catalog, scope, scopes)


def _rewrite_select_stars(select, security, catalog, scope=None, scopes=None):
    sources, other_sources = _select_sources(select, scope, scopes)
    new_expressions = []

    for expression in select.expressions:
        # SELECT *
        if isinstance(expression, exp.Star):
            if other_sources:
                raise ValueError(
                    "SELECT * over a subquery or derived table "
                    f"({', '.join(other_sources)}) can't be expanded to "
                    "authorised columns - list the columns instead."
                )
            for source in sources:
                new_expressions += _columns_of(source, security, catalog)
            continue

        # SELECT alias.*
        if isinstance(expression, exp.Column) and isinstance(expression.this, exp.Star):
            reference = expression.table
            matching = next(
                (s for s in sources if s["reference"].lower() == reference.lower()),
                None)
            if matching is None:
                raise ValueError(f"Unable to determine table for '{reference}.*'.")
            source = dict(matching, reference=reference)
            new_expressions += _columns_of(source, security, catalog)
            continue

        new_expressions.append(expression)

    select.set("expressions", new_expressions)


# ---------------------------------------------------------------------------
# Restricted columns in the SELECT list
# ---------------------------------------------------------------------------

def strip_denied_projection_tree(tree, security):
    """
    Remove restricted columns from the SELECT list, in place, so a
    question like "tell me more about Ernst Handel" is answered without
    phone/fax/address instead of being blocked outright. This matches how
    SELECT * already behaves (rewrite_select_stars_tree omits restricted
    columns).

    Only plain column outputs are removed:
        SELECT phone ...            -> removed
        SELECT c.phone AS tel ...   -> removed
    Anything else that uses a restricted column is left in place, so the
    full validation that runs afterwards still BLOCKS it:
        WHERE phone LIKE '030%'     (filtering can reveal the value)
        ORDER BY / GROUP BY / JOIN on a restricted column
        CONCAT(phone, fax), CASE ... phone ...  (derived values)

    Returns the removed column names; the tree is unchanged when nothing
    is removed (not a plain SELECT, an unauthorised table, nothing
    restricted, or nothing would be left). A UNION is never stripped:
    removing a column from one branch would misalign the others.
    """
    if not isinstance(tree, exp.Select):
        return []

    try:
        scopes = _QueryScopes(tree)
    except Exception:
        return []        # validation fails closed on the same query

    table_aliases, reason = build_table_alias_map(tree, security, scopes.cte_refs)
    if reason:
        return []
    scope = scopes.scope_of(tree)

    kept = []
    removed = []

    for expression in tree.expressions:
        target = expression.this if isinstance(expression, exp.Alias) else expression

        if (
            isinstance(target, exp.Column)
            and not isinstance(target.this, exp.Star)
            and _table_denying_column(target, table_aliases, security, scopes, scope)
        ):
            removed.append(target.name)
            continue

        kept.append(expression)

    if not removed or not kept:
        return []

    tree.set("expressions", kept)
    return removed


def get_authorized_columns(catalog, full_table):
    """Return columns exposed by the security-filtered schema catalog."""
    table = catalog.get_table(full_table)

    if not table:
        return []

    return [column["name"] for column in table["columns"]]


# ---------------------------------------------------------------------------
# Query limits
# ---------------------------------------------------------------------------

def apply_query_limits_tree(tree):
    """Cap the rows a parsed SELECT or UNION returns, in place: add LIMIT
    MAX_ROWS when the query has no limit, and lower a literal limit above
    MAX_ROWS (LIMIT 1000, TOP 1000, FETCH NEXT 1000 ROWS) to MAX_ROWS; a
    smaller one ("top 10") is kept. The result policy caps the rows
    anyway, but only after the database has sent them all; this also
    keeps the SQL honest, so the explanation isn't told about a limit
    that never applied."""
    limit = tree.args.get("limit")
    if limit is None:
        tree.set(
            "limit",
            exp.Limit(expression=exp.Literal.number(MAX_ROWS)),
        )
        return
    key = "count" if isinstance(limit, exp.Fetch) else "expression"
    value = limit.args.get(key)
    if isinstance(value, exp.Literal) and not value.is_string:
        try:
            if int(value.this) > MAX_ROWS:
                limit.set(key, exp.Literal.number(MAX_ROWS))
        except ValueError:
            pass


# ---------------------------------------------------------------------------
# NULLs in a descending sort
# ---------------------------------------------------------------------------
# PostgreSQL sorts NULLs first in DESC order, so "customers with the
# highest lifetime spending" (a LEFT JOIN to orders, SUM per customer)
# lists the customers with no orders - SUM of nothing is NULL - above
# every real total, and a "top 10" shows ten NULLs (AdventureWorks Q8,
# Q108). Nobody asking for the highest means "unknown first", so every
# DESC sort gets NULLS LAST - in ORDER BY and in window functions
# (ROW_NUMBER() OVER (ORDER BY ... DESC)) alike. sqlglot can't tell an
# explicit DESC NULLS FIRST from the default, so a query that writes
# NULLS FIRST anywhere is left as written.

_NULLS_FIRST = re.compile(r"\bNULLS\s+FIRST\b", re.IGNORECASE)


def apply_null_ordering_tree(tree, sql):
    """Add NULLS LAST to every DESC sort, in place, on an engine that sorts
    NULLs first in DESC (engine.nulls_first_on_desc). `sql` is the text the
    tree came from, to see whether it asked for NULLS FIRST itself."""
    if not getattr(active_engine(), "nulls_first_on_desc", False) or _NULLS_FIRST.search(sql):
        return
    for ordered in tree.find_all(exp.Ordered):
        if ordered.args.get("desc"):
            ordered.set("nulls_first", False)


# ---------------------------------------------------------------------------
# QUALIFY
# ---------------------------------------------------------------------------
# The model sometimes writes QUALIFY (Snowflake / BigQuery: filter on a
# window function, e.g. QUALIFY ROW_NUMBER() OVER (...) <= 3). PostgreSQL
# and SQL Server have no QUALIFY, so sqlglot renders it as a subquery
# filtered outside:
#
#     SELECT a, rn FROM (SELECT a, ROW_NUMBER() ... AS rn FROM t
#                        ORDER BY a LIMIT 100) AS _t WHERE rn <= 3
#
# Left to the renderer, that happens after the row limit was added, so the
# limit (and the ORDER BY) end up INSIDE, before the filter: the database
# could cap the rows before the top-n filter and drop rows that should be
# there, and the order isn't guaranteed outside the subquery. QUALIFY runs
# before ORDER BY and LIMIT, so here the rewrite is done first and both
# move to the outer query.


@lru_cache(maxsize=None)
def _dialect_has_qualify(dialect):
    """True when the dialect renders QUALIFY as written."""
    probe = sqlglot.parse_one("SELECT a FROM t QUALIFY a = 1", read="snowflake")
    return "QUALIFY" in probe.sql(dialect=dialect).upper()


def _outer_order(inner):
    """
    The subquery's ORDER BY rewritten for the outer query, by output name.
    A term that is one of the subquery's columns (sqlglot adds those the
    QUALIFY filter uses) or a position (ORDER BY 2) is named; any other
    term is added to the subquery as _o1, _o2, ... and sorted on there.
    None for a SELECT DISTINCT whose ORDER BY isn't all selected columns:
    an added column would change which rows are distinct.
    """
    selects = inner.selects
    names = {}
    for projection in selects:
        name = projection.alias_or_name
        names[projection.sql().lower()] = name
        names[name.lower()] = name
        if isinstance(projection, exp.Alias):
            names[projection.this.sql().lower()] = name
    taken = {p.alias_or_name.lower() for p in selects}
    ordered, added = [], []
    for term in inner.args["order"].expressions:
        key = term.this
        if isinstance(key, exp.Literal) and not key.is_string \
                and key.this.isdigit() and 1 <= int(key.this) <= len(selects):
            name = selects[int(key.this) - 1].alias_or_name
        else:
            name = names.get(key.sql().lower())
        if name is None:
            n = len(added) + 1
            while f"_o{n}" in taken:
                n += 1
            name = f"_o{n}"
            taken.add(name)
            added.append(exp.alias_(key.copy(), name))
        moved = term.copy()
        moved.set("this", exp.Column(this=ident(name)))
        ordered.append(moved)
    if added and inner.args.get("distinct"):
        return None
    if added:
        inner.set("expressions", list(selects) + added)
    return exp.Order(expressions=ordered)


def eliminate_qualify_tree(tree):
    """
    A SELECT with QUALIFY rewritten, for a dialect without QUALIFY, as
    sqlglot renders it - the query in a subquery, filtered outside - but
    with the ORDER BY, LIMIT and OFFSET on the outer query (see
    _outer_order for the one case the ORDER BY stays inside). Returns the (possibly new) tree;
    anything else is returned unchanged.
    """
    if (not isinstance(tree, exp.Select) or not tree.args.get("qualify")
            or _dialect_has_qualify(active_dialect())):
        return tree
    limit, offset = tree.args.get("limit"), tree.args.get("offset")
    tree.set("limit", None)
    tree.set("offset", None)

    outer = eliminate_qualify(tree)
    inner = (outer.args.get("from_") or outer.args.get("from")).this.this
    if inner.args.get("order"):
        order = _outer_order(inner)
        if order is not None:
            inner.set("order", None)
            outer.set("order", order)
    if limit is not None:
        outer.set("limit", limit)
    if offset is not None:
        outer.set("offset", offset)
    return outer


# ---------------------------------------------------------------------------
# Preparation: parse once, transform the tree, check the final text
# ---------------------------------------------------------------------------

@dataclass
class PreparedSql:
    """
    Result of prepare_sql().

        sql            the SQL as it stands (the final, checked SQL when
                       failure_reason is None; otherwise the SQL at the
                       step that stopped it)
        withheld       restricted columns removed from the SELECT list
        stripped_sql   the SQL just after they were removed, or None
        rewritten      True when SELECT * expansion or the row limit
                       changed the SQL
        failure_reason why validation stopped it (a Reason), or None
    """
    sql: str
    withheld: list = field(default_factory=list)
    stripped_sql: str | None = None
    rewritten: bool = False
    failure_reason: Reason | None = None


def prepare_sql(sql, security, catalog):
    """
    Make model-generated SQL safe to run:

        parse
          -> drop restricted columns from the SELECT list
          -> validate (structure + authorisation)
          -> expand SELECT * to authorised columns, rewrite QUALIFY,
             add the row limit, NULLS LAST on DESC sorts (PostgreSQL)
          -> validate the FINAL TEXT again

    The statement is parsed once and every step works on that tree. The
    only re-parse is the last check, which is deliberately run on the
    exact text that will be executed rather than the in-memory tree, so
    nothing that changes in turning the tree back into SQL can slip
    past it. (execute_sql_with_sources() runs its own structural check on
    that same text as the final gate.)

    Restricted columns used anywhere other than the SELECT list (WHERE,
    JOIN, ORDER BY, inside expressions) are left in place and blocked by
    validation. Restricted columns are stripped only from a plain SELECT;
    a UNION has each branch's * expanded and the row limit added, like a
    SELECT.

    Raises ValueError when a SELECT * can't be expanded.
    """
    try:
        tree = parse_single_sql(sql)
    except SqlPolicyError as ex:
        return PreparedSql(sql=sql, failure_reason=ex.reason)

    result = PreparedSql(sql=sql)

    result.withheld = strip_denied_projection_tree(tree, security)
    if result.withheld:
        result.sql = result.stripped_sql = tree.sql(dialect=active_dialect())

    # Not strict yet: a column of a derived table or WITH query that only
    # its * (expanded next) can supply passes here; the final check below
    # is strict.
    allowed, reason = validate_tree(tree, security, catalog, strict=False)
    if not allowed:
        result.failure_reason = reason
        return result

    rewrite_select_stars_tree(tree, security, catalog)
    tree = eliminate_qualify_tree(tree)
    apply_query_limits_tree(tree)
    apply_null_ordering_tree(tree, sql)
    final_sql = tree.sql(dialect=active_dialect())
    if final_sql != result.sql:
        result.sql = final_sql
        result.rewritten = True

    allowed, reason = is_authorized_sql(result.sql, security, catalog)
    if not allowed:
        result.failure_reason = reason

    return result
