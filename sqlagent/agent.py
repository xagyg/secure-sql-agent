# Copyright (c) 2026 Brad Long
# Author: Brad Long
#
# The agent pipeline (run_agent): route the question, generate SQL, apply
# the controls, execute, explain. Every exit returns a result dict (see
# run_agent's docstring) so the REPL and the API get the same answer; the
# console log is printed as it goes.

import logging
from dataclasses import dataclass

from sqlagent.controls.messages import (
    WITHHELD_LABEL,
    WITHHELD_NOTE,
    WITHHELD_RULE,
    block_rule,
    clarify_message,
    no_query_message,
    off_topic_message,
    overview_message,
    rule_label,
    rule_message,
)
from sqlagent.controls.question_policy import (
    follow_up_asks_restricted,
    is_overview_question,
    mentions_denied_column,
)
from sqlagent.controls.result_policy import apply_result_policy
from sqlagent.controls.sql_policy import (
    MAX_ROWS,
    TABLE_NOT_AUTHORISED,
    UNPARSEABLE,
    UNRESOLVED,
    prepare_sql,
)
from sqlagent.adaptive.history import format_results_table, summarise_result
from sqlagent.adaptive.llm import (
    CORRECTION_SQL_CHARS,
    HISTORY_SAMPLE_ROWS,
    HISTORY_SUMMARY_CHARS,
    HISTORY_VALUE_CHARS,
    MAX_HISTORY_TURNS,
    classify_model_output,
    looks_like_write_request,
    correct_sql,
    explain_results,
    generate_sql,
)
from sqlagent.adaptive.domains import parse_context_tags
from sqlagent.controls.row_scope import RowScopeError, apply_row_scope
from sqlagent.execution.engines import active_dialect, active_engine
from sqlagent.execution.sql_diagnostics import (
    AmbiguousColumnError,
    FanOutError,
    JoinMismatchError,
    ambiguous_column_hint,
    fan_out_hint,
    find_fan_out,
    find_mismatched_joins,
    join_mismatch_hint,
    diagnose_sql_error,
    find_ambiguous_subquery_columns,
    PlaceholderError,
    UnknownColumnError,
    find_placeholders,
    placeholder_hint,
    similar_tables,
    find_unknown_columns,
    json_correction_hint,
    missing_column_hint,
)
from sqlagent.execution.sql_execution import execute_sql_with_sources
from sqlagent.settings import get_settings
from sqlagent.sql_display import format_sql
from sqlagent.adaptive.text_match import tokenize

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Agent
# ---------------------------------------------------------------------------
# Each step of the pipeline returns its normal value (the SQL, the rows,
# ...) and ends the request by raising _Finished with the result dict the
# caller gets. _run_pipeline() catches it once.

class _Finished(Exception):
    """The request is over: `result` is the dict run_agent() returns."""

    def __init__(self, result):
        super().__init__(result.get("answer"))
        self.result = result


@dataclass
class _Retry:
    """
    A first query stopped in a way that gets one rewrite (see
    _prepare_sql):

        kind    "table" (a table outside the role's schema) or "parse"
                (SQL the parser couldn't read, or a reference the query
                doesn't define - see sql_policy.UNRESOLVED)
        reason  the Reason it was stopped for
        hint    the correction hint, when not the default for its kind
        action  what the log says the model is asked to do
    """
    kind: str
    reason: object
    hint: str | None = None
    action: str | None = None


def _pretty_sql(sql):
    """SQL laid out one clause per line (repl.yaml sql_format), for the
    console only. What runs, what the model sees and the history keep the
    compact text. Returned as is when it can't be parsed."""
    return format_sql(sql, active_dialect(), get_settings().repl.sql_format)


def _is_unparseable(reason):
    """
    True when a prepare_sql() failure is SQL the parser couldn't read: a
    technical failure, not a guardrail firing, so it is reported as
    "error". Everything else (restricted table/column, not read-only,
    several statements) is a policy decision.
    """
    return getattr(reason, "code", None) == UNPARSEABLE


def _is_unresolved(reason):
    """
    True when a prepare_sql() failure is a reference the query doesn't
    define (an alias missing from FROM / JOIN, a column a subquery or WITH
    query doesn't output): a mistake in the SQL, reported as "error" like
    unparseable SQL, never as a security block.
    """
    return getattr(reason, "code", None) == UNRESOLVED


def _result(answer, sql=None, *, blocked=False, reason=None, rule=None,
            label=None, outcome=None, row_count=None, domain=None):
    """
    The dict run_agent() returns (see its docstring). rule_label is taken
    from BLOCK_RULES unless label is given.
    """
    if label is None and rule is not None:
        label = rule_label(rule)
    return {
        "answer": answer,
        "blocked": blocked,
        "reason": reason,
        "rule": rule,
        "rule_label": label,
        "sql": sql,
        "domain": domain,
        "outcome": outcome,
        "row_count": row_count,
    }


def _policy_block(rule, sql=None):
    """A guardrail stopped the request: log and return the rule's
    generic message."""
    message = rule_message(rule)
    logger.info(f"\n[answer] {message}")
    return _result(message, sql, blocked=True, reason="policy", rule=rule)


def _restricted_if_named(question, security, sql=None):
    """The "restricted" block when the question names a column this role
    is denied, else None."""
    if mentions_denied_column(question, security):
        logger.info("\n[security] Question refers to a restricted column.")
        return _policy_block("restricted_data", sql)
    return None


def _not_available(question, security, sql=None, corrected=False):
    """
    The model said the data isn't in the schema (DATA_NOT_AVAILABLE),
    first time or (corrected) in a rewrite: "restricted" when the
    question names a column this role is denied, otherwise "not
    available".
    """
    restricted = _restricted_if_named(question, security, sql)
    if restricted:
        return restricted
    if corrected:
        logger.info("\n[agent] Correction: the requested data isn't in the "
                    "authorised schema.")
    else:
        logger.info("\n[security] Requested data isn't in the authorised schema.")
    return _policy_block("not_available", sql)


def _error(message, sql=None):
    """A technical failure (not a guardrail)."""
    return _result(message, sql, reason="error")


def _validation_failure(reason, sql):
    """Build the result dict for a prepare_sql() failure."""
    # A mistake in the SQL is logged as [sql], a policy decision as
    # [security], so the log doesn't blame security for a typo.
    tag = "sql" if (_is_unparseable(reason) or _is_unresolved(reason)) else "security"
    logger.info(f"\n[{tag}] {reason}")

    rule = block_rule(reason)

    if not (_is_unparseable(reason) or _is_unresolved(reason)):
        return _policy_block(rule, sql)

    message = rule_message(rule)
    logger.info(f"\n[answer] {message}")
    return _error(message, sql)


def _prepare_sql(sql, security, catalog, table_retry=False):
    """
    Make generated SQL safe to run (see sql_policy.prepare_sql) and log
    each change. Used for the first query and for a corrected one, so
    both get exactly the same checks.

    Returns (sql, withheld, retry). Raises _Finished when validation
    stopped the query; errors from the rewrite step are raised for the
    caller to report. retry is None, except with table_retry (the first
    attempt only), when a query stopped because it reads a table outside
    the role's schema, can't be parsed, or refers to something it doesn't
    define gets a _Retry instead of _Finished (see _prepare_with_retries).
    """
    prepared = prepare_sql(sql, security, catalog)

    if prepared.withheld:
        logger.info(f"\n[security] Restricted column(s) withheld: "
                    f"{', '.join(prepared.withheld)}")
        logger.info("\n[sql after withholding]")
        logger.info(_pretty_sql(prepared.stripped_sql))

    if prepared.rewritten:
        logger.info("\n[sql after rewrite]")
        logger.info(_pretty_sql(prepared.sql))
#    elif not prepared.failure_reason:
#        # Every check still ran; the SQL was already in its final form
#        # (e.g. a one-line correction with a LIMIT). Say so, so the log
#        # shows the checks for every query that runs.
#        logger.info("\n[sql] Checked - no rewrite needed")

    reason = prepared.failure_reason
    retry = None
    if reason:
        if table_retry and getattr(reason, "code", None) == TABLE_NOT_AUTHORISED:
            logger.info(f"\n[security] {reason}")
            retry = _Retry("table", reason)
        elif table_retry and _is_unparseable(reason):
            logger.info(f"\n[sql] {reason}")
            retry = _Retry("parse", reason)
        elif table_retry and _is_unresolved(reason):
            # An alias the query never defines (p.firstname with no
            # person p), a column a subquery or WITH query doesn't output.
            # A mistake in the SQL, not a security issue: one rewrite.
            logger.info(f"\n[sql] {reason}")
            retry = _Retry("parse", reason, hint=unresolved_hint(reason),
                           action="fix the query's references")
        else:
            raise _Finished(_validation_failure(reason, prepared.sql))

    return prepared.sql, prepared.withheld, retry


# ---------------------------------------------------------------------------
# A table that isn't in the role's schema: an invented name gets one
# retry, a real table the role can't see gets none
# ---------------------------------------------------------------------------
# The model sometimes writes a table it remembers rather than one it was
# shown (timesheet_line, account_payment_rel, Northwind's "order details").
# That gets one rewrite using only the schema it was given, or
# DATA_NOT_AVAILABLE. Nothing leaks: the hint names only the table the
# model wrote itself. The hint tells the model not to answer from a table
# that means something else.
#
# A REAL table this role can't see (purchaseorderheader for a sales role)
# is not retried: the answer is "not available" straight away. Retried,
# those nearly always came back DATA_NOT_AVAILABLE anyway (5 of 6 in an
# AdventureWorks run), and the one that didn't answered from a look-alike
# join with wrong counts. Whether a table is real comes from the catalog
# (database_table_names), not from word-matching on the question, and the
# message is the same generic "not available / may be restricted" either
# way, so it doesn't confirm the table exists.

def _rewrite_once(question, schema, sql, error, hint, security, catalog,
                  on_same_sql):
    """
    Ask the model for one rewrite of `sql` that failed with `error`, then
    prepare it like any other query. Returns (sql, withheld) ready to
    run; raises _Finished for not available, an error, a rewrite that
    fails validation, or on_same_sql() when the model sends the same SQL
    back.
    """
    try:
        corrected = correct_sql(question, schema, sql, error, hint)
    except Exception as ex:
        logger.warning(f"\n[CORRECTION ERROR] {ex}")
        raise _Finished(_error("I couldn't correct that query.", sql)) from ex

    logger.info("\n[corrected sql]")
    logger.info(corrected)

    if classify_model_output(corrected) == "not_available":
        raise _Finished(_not_available(question, security, sql, corrected=True))

    if _normalise_sql(corrected) == _normalise_sql(sql):
        logger.info("\n[agent] Correction produced the same SQL. Stopping.")
        raise _Finished(on_same_sql())

    sql, withheld, _ = _prepare_or_finish(corrected, security, catalog)
    return sql, withheld


def _prepare_or_finish(sql, security, catalog, table_retry=False):
    """_prepare_sql(), with an error in the rewrite step (e.g. a SELECT *
    that can't be expanded) ending the request as a technical error."""
    try:
        return _prepare_sql(sql, security, catalog, table_retry=table_retry)
    except _Finished:
        raise
    except Exception as ex:
        logger.warning(f"\n[error] {ex}")
        message = "I couldn't safely prepare the query for execution."
        logger.info(f"\n[answer] {message}")
        raise _Finished(_error(message, sql)) from ex


def _retry_unavailable_table(question, schema, sql, retry, security, catalog):
    """
    A query stopped for reading a table outside the role's schema. A real
    table the role can't see ends it as "not available", with no retry;
    an invented name gets one rewrite. Returns (sql, withheld) for the
    rewrite; raises _Finished otherwise (blocked / not available / error).
    """
    reason = retry.reason
    bare = reason.table.split(".")[-1]

    if bare.strip('"[]`').lower() in catalog.database_table_names:
        logger.info(f"\n[security] {bare} is a table this role can't see; "
                    "not retried.")
        raise _Finished(_not_available(question, security, sql))

    # An invented name: suggest the closest tables ("order details" ->
    # order_details). Only tables the role can see, so the hint never
    # names a hidden one.
    visible = [t for t in catalog.tables
               if not security.tables or t in security.tables]
    closest = similar_tables(bare, visible)
    if closest:
        logger.info(f"\n[sql] Closest table(s) to {bare}: {', '.join(closest)}")

    hint = (
        "TABLE NOT AVAILABLE\n"
        f"- {bare} is not in the schema you were given.\n"
        + (f"- Closest tables in the schema: {', '.join(closest)}\n"
           if closest else "") +
        "Use only the tables listed in DATABASE SCHEMA. If the question needs\n"
        "data that isn't in them, return exactly DATA_NOT_AVAILABLE - do not\n"
        "answer it from a table that means something else.\n"
    )
    logger.info(f"\n[agent] Asking Ollama to rewrite it without {bare}...")
    return _rewrite_once(
        question, schema, sql, f"Table {bare} is not available.", hint,
        security, catalog,
        on_same_sql=lambda: _policy_block(block_rule(reason), sql))


# ---------------------------------------------------------------------------
# SQL the parser couldn't read: one retry
# ---------------------------------------------------------------------------
# Usually a pattern copied wrongly - e.g. the financial-year lookup written
# as a second FROM after the WHERE. Nothing was run and nothing is unsafe
# about asking again: the rewrite goes through every check in
# _prepare_sql() like any other query, and a second parse failure ends it.

def unresolved_hint(reason):
    """The correction hint for a sql_policy.UNRESOLVED reason. It names
    only what the model's own SQL wrote (an alias, a column of its own
    subquery), never anything from the hidden schema."""
    return (
        "QUERY REFERENCE NOT DEFINED\n"
        f"- {reason}\n"
        "- Every qualifier (x.column) must be a table, subquery or WITH query\n"
        "  in the FROM or JOIN of that query (or of an enclosing one). Add\n"
        "  the missing JOIN, or use the alias the table already has.\n"
        "- A column of a subquery or WITH query must be one it SELECTs: add\n"
        "  it to that SELECT list (with AS name), then use that name.\n"
        "- Give each WITH query a name that is not a table name.\n"
    )


def _retry_unparseable(question, schema, sql, retry, security, catalog):
    """
    One rewrite of a query the parser couldn't read, or (retry.hint) one
    that refers to something it doesn't define. Returns (sql, withheld)
    for the rewrite; raises _Finished otherwise (not available / error).
    """
    hint = retry.hint or (
        "SQL COULD NOT BE PARSED\n"
        "- The query is not valid SQL. Write ONE SELECT statement with a\n"
        "  single FROM clause. Put any lookup it needs from another table\n"
        "  in a subquery in the WHERE clause, e.g. col > (SELECT ... FROM\n"
        "  other_table t WHERE t.id = x.other_id) - never a second FROM\n"
        "  after the WHERE. For several steps, use WITH queries (CTEs).\n"
    )
    logger.info(f"\n[agent] Asking Ollama to {retry.action or 'rewrite it as valid SQL'}...")
    return _rewrite_once(
        question, schema, sql, _sanitize_sql_error_for_llm(retry.reason),
        hint, security, catalog,
        on_same_sql=lambda: _validation_failure(retry.reason, sql))


def _check_before_running(sql, catalog):
    """
    The pre-run check: SQL that is valid - it parses and the database
    would accept it - but can't give a correct answer. Each finding
    raises an error the correction step has a hint for, so the query is
    corrected without a database round trip:

      - an unfilled parameter placeholder (%s, $1, ?, :name): it would
        run against the marker itself (PlaceholderError)
      - an unqualified column in a subquery that the subquery's own
        table has, though an outer table has it too: the database binds
        it to the inner table without an error, and a correlated
        subquery then silently matches the wrong rows
        (AmbiguousColumnError, see find_ambiguous_subquery_columns)
      - a column that isn't in the role's catalog (UnknownColumnError;
        only with query.check_columns, see find_unknown_columns)
      - a join of two key columns that hold different kinds of id
        (JoinMismatchError; only with query.check_joins, see
        find_mismatched_joins)
      - SUM / COUNT / AVG over a table joined to two tables that each
        have many rows per row of it, which repeats rows and inflates
        the totals (FanOutError; only with query.check_fan_out, see
        find_fan_out)
    """
    placeholders = find_placeholders(sql)
    if placeholders:
        logger.info(f"\n[sql] Pre-run check: unfilled placeholder "
                    f"{', '.join(placeholders)}")
        raise PlaceholderError(placeholders)
    ambiguous = find_ambiguous_subquery_columns(sql, catalog)
    if ambiguous:
        names = ", ".join(f"{column} (means {inner}.{column}, not {outer}.{column})"
                          for column, inner, outer in ambiguous)
        logger.info(f"\n[sql] Pre-run check: unqualified column in a subquery - {names}")
        raise AmbiguousColumnError(ambiguous)
    if get_settings().query.check_columns:
        unknown = find_unknown_columns(sql, catalog)
        if unknown:
            names = ", ".join(
                f"{qualifier}.{column}" if qualifier else column
                for column, qualifier, _ in unknown)
            logger.info(f"\n[sql] Pre-run check: not in the schema - {names}")
            raise UnknownColumnError(unknown)
    if get_settings().query.check_joins:
        mismatched = find_mismatched_joins(sql, catalog)
        if mismatched:
            names = "; ".join(f"{f['left']} = {f['right']}" for f in mismatched)
            logger.info(f"\n[sql] Pre-run check: join on unrelated columns - {names}")
            raise JoinMismatchError(mismatched)
    if get_settings().query.check_fan_out:
        fan_out = find_fan_out(sql, catalog)
        if fan_out:
            names = "; ".join(f"{f['parent']} -> {' and '.join(f['children'])}"
                              for f in fan_out)
            logger.info(f"\n[sql] Pre-run check: totals multiplied by the joins - {names}")
            raise FanOutError(fan_out)


# The answer to a query that ran and matched nothing.
NO_ROWS_ANSWER = ("No matching records were found. If you expected some, "
                  "try rephrasing the question or checking the spelling "
                  "of any names.")

# The table shown instead of the explanation (--no-explain): repl.yaml
# table_rows and table_value_chars.
TABLE_ROWS = get_settings().repl.table_rows
TABLE_VALUE_CHARS = get_settings().repl.table_value_chars


def _results_without_explanation(results, withheld):
    """The answer when the LLM explanation is skipped: the row count,
    anything withheld, and the first rows as a table."""
    count = len(results)
    lines = [f"{count} row(s)"
             + (f" (the row limit of {MAX_ROWS}; there may be more)"
                if count >= MAX_ROWS else "") + "."]
    if withheld:
        lines.append(f"Withheld by policy: {', '.join(sorted(set(withheld)))}.")
    lines += ["", format_results_table(results, max_rows=TABLE_ROWS,
                                       max_value_chars=TABLE_VALUE_CHARS)]
    return "\n".join(lines)


def _sql_for_correction(sql, generated_sql):
    """
    The SQL to show the model when asking it to fix a failed query: the
    prepared SQL that ran, unless that is over llm.correction_sql_chars
    (SELECT * expanded to hundreds of columns), when the model's own SQL
    is shorter and enough to fix. A 300-column SELECT list once pushed
    the correction past the read timeout.
    """
    if len(sql) > CORRECTION_SQL_CHARS and generated_sql \
            and len(generated_sql) < len(sql):
        logger.info(f"\n[agent] The prepared SQL is long ({len(sql)} characters) - "
                    "showing the model its own SQL for the correction")
        return generated_sql
    return sql


def _normalise_sql(sql):
    """For comparing two queries: case, whitespace and a trailing ";"
    ignored."""
    return " ".join(sql.strip().rstrip(";").split()).lower()


def _sanitize_sql_error_for_llm(error_text):
    """
    Remove schema detail (PostgreSQL's DETAIL/HINT sections, say) before
    sending a database error to Ollama; see the engine's sanitize_error().

    The full database error remains available locally for diagnostics, but
    hints/details must not disclose physical schema information to the
    correction model.
    """
    return active_engine().sanitize_error(error_text)


def _available_areas(catalog):
    """
    The Domain of Discourse labels this role can see (domains with at
    least one authorised table). Labels are generic ("Sales"), never
    table names, so they are safe to show the user.
    """
    resolver = getattr(catalog, "domain_resolver", None)
    if resolver is None:
        return []
    return [
        domain["label"]
        for key, domain in resolver.domains.items()
        if resolver.domain_tables.get(key)
    ]


def run_agent(question, catalog, history, security, explain=True):
    """
    Complete agent cycle:

        User
          ↓
        Who / What / Where -> Domain of Discourse
          ↓
        Partial schema (domain anchors + relationship hops)
          ↓
        Conversation History
          ↓
        Ollama
          ↓
        SQL
          ↓
        Structural Safety
          ↓
        Authorisation
          ↓
        SELECT * Rewrite
          ↓
        Query Limit
          ↓
        Re-validation
          ↓
        Database (PostgreSQL or SQL Server)
          ↓
        Results
          ↓
        Ollama (none for 0 rows, or with --no-explain)
          ↓
        Explanation
          ↓
        Conversation History

    Returns a dict:
        {
            "answer":  str,
            "blocked": bool,               # True only when policy stopped it
            "reason":  "policy" | "error" | None,
            "rule":    str | None,         # rule code, policy blocks only
            "rule_label": str | None,      # short UI label, policy blocks only
            "sql":     str | None,
            "domain":  str | None,         # Domain of Discourse label
            "outcome": str | None,         # answered without SQL: "unclear",
                                           # "off_topic", "overview",
                                           # "no_question"
            "row_count": int | None,       # rows returned, when a query ran
        }

    reason:
        "policy" - a guardrail stopped the request (blocked=True), or
                   the query ran with restricted columns left out
                   (blocked=False, rule="fields_withheld")
        "error"  - a technical failure, e.g. the query couldn't be
                   prepared or corrected (blocked=False)
        None     - the query ran normally
    """
    # ---------------------------------------------------------
    # Who / What / Where -> Domain of Discourse (see domains.py)
    # ---------------------------------------------------------
    # [where=...] / [who=...] / [explain] tags are removed here, so
    # neither the LLM nor the conversation history ever sees them.
    context = parse_context_tags(question)
    question = context.question

    if context.where or context.who:
        logger.info(f"\n[context] where={context.where!r} who={context.who!r}")
    if context.explain and not explain:
        # [explain] turns the explanation on for this question only.
        logger.info("\n[context] [explain]: explaining this result")
        explain = True

    if not question:
        return _result("Please add a question to go with the context tag.",
                       outcome="no_question")

    # ---------------------------------------------------------
    # A question about the database itself ("What does Northwind
    # have?"). Answered from the areas this role can see; no model
    # call, no SQL.
    # ---------------------------------------------------------
    if is_overview_question(question):
        logger.info("\n[agent] Question about the database itself; "
                    "listing the available areas.")
        message = overview_message(_available_areas(catalog))
        logger.info(f"\n[answer] {message}")
        return _result(message, outcome="overview")

    # ---------------------------------------------------------
    # Something this database doesn't record (semantic model
    # not_recorded, e.g. Odoo timesheets): "not available", decided
    # here rather than by the model, which kept answering from columns
    # that only looked similar.
    # ---------------------------------------------------------
    missing = catalog.semantic.not_recorded_match(tokenize(question))
    if missing:
        name, phrase, description = missing
        logger.info(f"\n[semantic] Not recorded in this database: {name} "
                    f"(the question says \"{phrase}\")"
                    + (f" - {description}" if description else ""))
        return _policy_block("not_available")

    resolver = catalog.domain_resolver
    previous_domain = history[-1].get("domain") if history else None

    # The last turn that returned rows. A query that found nothing (e.g.
    # the model guessed the wrong table) mustn't redirect the
    # conversation, so follow-ups anchor on this turn's tables. Turns
    # recorded before row_count was stored count as having rows.
    anchor_turn = next(
        (turn for turn in reversed(history) if turn.get("row_count", 1) > 0),
        None,
    )

    decision = resolver.resolve(
        question,
        roles=security.roles if security else (),
        where=context.where,
        who=context.who,
        previous_domain=previous_domain,
    )
    logger.info(f"\n[domain] {decision.summary()}")

    logger.info("\n[agent] Generating SQL...")

    # A follow-up - only weak evidence ("What is Thomas's full name?") or
    # none at all ("What information do you have about Jose?") - starts
    # from the tables the previous query used, not from every table whose
    # column words happen to match or the domain's fallback list (which
    # e.g. adds employees and makes "Jose" ambiguous). Only tables in the
    # role's catalog are used.
    anchors = None
    if decision.mode == "follow_up" and anchor_turn:
        anchors = catalog.tables_in_sql(anchor_turn.get("sql"))
        if anchors:
            names = ", ".join(sorted(anchors))
            logger.info(f"\n[schema] Follow-up - starting from the previous "
                        f"query's tables: {names}")

    # ---------------------------------------------------------
    # The follow-up asks for something restricted on the table the
    # conversation is about ("What is Thomas's address?" after a
    # customers query). Answer now, before the model can substitute an
    # unrestricted look-alike from a neighbouring table (orders.
    # ship_address) and report "not found" instead.
    # ---------------------------------------------------------
    if anchors and follow_up_asks_restricted(question, security, catalog, anchors):
        logger.info("\n[security] Follow-up asks for a column restricted on "
                    "the conversation's table.")
        result = _policy_block("restricted_data")
        result["domain"] = decision.label
        return result

    schema = catalog.discover_schema(
        question, scope=resolver.scope(decision), anchors=anchors or None)

    logger.info(f"\n[schema] Retrieved context: {len(schema.splitlines())} lines, "
                f"{catalog.context_summary(schema)}")

    result = _run_pipeline(
        question, catalog, history, security, schema,
        decision.domains[0] if decision.domains else None,
        explain=explain,
    )
    # The domain label is generic ("Purchasing & Inventory"), so it is
    # safe to show in the UI. Table names are never returned.
    result["domain"] = decision.label
    return result


def _execute(sql, security):
    """
    Apply the user's row scope, run the query and apply the result
    policy. Returns (rows, removed), where removed lists result columns
    taken out by policy.

    Row scope is applied here, just before execution, so every query -
    first try or corrected - gets it, and the rest of the pipeline (the
    correction and explanation steps, the conversation history) keeps
    the SQL as the model wrote it: the user's entitlements never reach a
    prompt. RowScopeError propagates; the caller blocks the query.
    """
    scoped_sql = apply_row_scope(sql, security.row_filters, active_dialect())
    if scoped_sql != sql:
        logger.info("\n[security] Row scope applied:")
        logger.info(_pretty_sql(scoped_sql))
    results, sources = execute_sql_with_sources(scoped_sql)
    results, removed = apply_result_policy(results, security, sources)

    if removed:
        logger.info(f"\n[security] Result column(s) withheld: {', '.join(removed)}")

    return results, removed


def _all_withheld(results):
    """True when the query returned rows but the result policy removed
    every column, so there is nothing left to explain."""
    return bool(results) and all(not row for row in results)


def _run_pipeline(question, catalog, history, security, schema, domain_key,
                  explain=True):
    """
    Generate, control, execute and explain - unchanged by domains. A step
    that ends the request raises _Finished with its result.
    """
    sql = generate_sql(question, schema, history, allowed_tables=catalog.tables)
    generated_sql = sql   # as the model wrote it, before any rewriting

    logger.info("\n[sql]")
    logger.info(sql)

    try:
        _stop_unless_sql(question, sql, security, catalog)
        sql, withheld = _prepare_with_retries(question, schema, sql,
                                              security, catalog)
        sql, results, withheld = _execute_with_correction(
            question, schema, sql, generated_sql, withheld, security, catalog)
        return _answer_from_results(question, sql, results, withheld,
                                    history, domain_key, explain)
    except _Finished as finished:
        return finished.result


# ---------------------------------------------------------------------------
# Step 1: did the model return a query at all?
# ---------------------------------------------------------------------------
def _stop_unless_sql(question, sql, security, catalog):
    """Raise _Finished with the answer for a reply that isn't SQL (a
    marker or prose); return when it is SQL and the pipeline goes on."""
    finished = _answer_without_sql(question, sql, security, catalog)
    if finished:
        raise _Finished(finished)


def _answer_without_sql(question, sql, security, catalog):
    """The result for a reply that isn't SQL (a marker or prose), or None
    when it is SQL."""
    output_kind = classify_model_output(sql)

    if output_kind == "write_request" and not looks_like_write_request(question):
        # The model used the write marker for a read-only question it
        # couldn't answer: either it asks for something restricted
        # ("what is joe's phone number?") or it was too vague ("what
        # does Northwind have?"). The marker says nothing about which,
        # so it is NOT reported as "not available / may be restricted":
        # that blamed security for a vague question.
        logger.info("\n[agent] Write marker without write intent; "
                    "treating as an unclear question.")
        output_kind = "unclear"

    if output_kind == "unclear":
        restricted = _restricted_if_named(question, security)
        if restricted:
            return restricted
        logger.info("\n[agent] Question too vague to answer with one query.")
        message = clarify_message(_available_areas(catalog))
        logger.info(f"\n[answer] {message}")
        return _result(message, outcome="unclear")

    if output_kind == "not_available":
        return _not_available(question, security)

    if output_kind == "write_request":
        # The model recognised a request to modify data and declined to
        # write SQL. Report it as the same read-only policy block the
        # validator would give a DELETE/UPDATE, rather than as a
        # parse failure ("couldn't be validated").
        logger.info("\n[security] Request to modify data; read-only access.")
        return _policy_block("read_only")

    if output_kind == "off_topic":
        logger.info("\n[agent] Not a data question.")
        message = off_topic_message()
        logger.info(f"\n[answer] {message}")
        return _result(message, outcome="off_topic")

    if output_kind == "no_sql":
        logger.info("\n[agent] Model did not return a SQL statement.")
        message = no_query_message()
        logger.info(f"\n[answer] {message}")
        return _error(message)

    return None


# ---------------------------------------------------------------------------
# Step 2: strip, validate, rewrite, re-validate (see _prepare_sql), with
# one rewrite for an invented table name and one for SQL that won't parse
# ---------------------------------------------------------------------------
def _prepare_with_retries(question, schema, sql, security, catalog):
    """(sql, withheld) ready to run; raises _Finished otherwise."""
    prepared_sql, withheld, retry = _prepare_or_finish(
        sql, security, catalog, table_retry=True)
    if retry is None:
        return prepared_sql, withheld
    if retry.kind == "table":
        return _retry_unavailable_table(question, schema, sql, retry,
                                        security, catalog)
    return _retry_unparseable(question, schema, sql, retry, security, catalog)


# ---------------------------------------------------------------------------
# Step 3: execute, with one correction when the query can't run
# ---------------------------------------------------------------------------
def _execute_with_correction(question, schema, sql, generated_sql, withheld,
                             security, catalog):
    """(sql that ran, rows, withheld); raises _Finished otherwise."""
    logger.info("\n[agent] Executing SQL...")

    try:
        _check_before_running(sql, catalog)
        results, removed = _execute(sql, security)
        return sql, results, withheld + removed
    except RowScopeError as ex:
        logger.info(f"\n[security] Row scope could not be applied: {ex}")
        raise _Finished(_policy_block("policy", sql)) from ex
    except Exception as ex:
        failed = ex

    tried = {_normalise_sql(generated_sql), _normalise_sql(sql)}
    again_left = get_settings().query.pre_run_corrections
    while True:
        try:
            return _correct_once(question, schema, sql, generated_sql, failed,
                                 withheld, security, catalog, tried,
                                 last_round=again_left <= 0)
        except _CorrectAgain as again:
            # The correction failed a check made before running it (a
            # join on unrelated columns, an alias it never defined, ...):
            # nothing reached the database, so it gets one more go, from
            # the corrected SQL and with that check's hint.
            again_left -= 1
            sql, failed, withheld = again.sql, again.failed, again.withheld
            logger.info("\n[agent] The correction failed a pre-run check; "
                        "correcting it again.")


# Failures found before a query reaches the database. A correction that
# fails one of these can be corrected again (query.pre_run_corrections):
# it costs a model call, not a database round trip, and the hint says
# exactly what to fix. A database error after a correction still ends it.
_PRE_RUN_ERRORS = (UnknownColumnError, PlaceholderError, AmbiguousColumnError,
                   JoinMismatchError, FanOutError)


class _QueryMistake(Exception):
    """A corrected query that validation stopped as a mistake in the SQL
    (sql_policy.UNRESOLVED / UNPARSEABLE): `reason` is the Reason."""

    def __init__(self, reason):
        super().__init__(str(reason))
        self.reason = reason


class _CorrectAgain(Exception):
    """A correction failed a pre-run check and may be corrected again."""

    def __init__(self, sql, failed, withheld):
        super().__init__(str(failed))
        self.sql, self.failed, self.withheld = sql, failed, withheld


def _correct_once(question, schema, sql, generated_sql, failed, withheld,
                  security, catalog, tried, last_round):
    """
    One correction of `sql`, which failed with `failed`: ask the model,
    check the answer like any query, run it. Returns (sql, rows,
    withheld). Raises _CorrectAgain when the correction fails a pre-run
    check and this isn't the last round; _Finished otherwise.
    """
    if isinstance(failed, _PRE_RUN_ERRORS + (_QueryMistake,)):
        logger.info("[agent] Not run: correcting it first.")
    else:
        logger.warning(f"\n[SQL ERROR] {failed}")

    correction_hint = _correction_hint(sql, failed, security, catalog)

    # A table the SQL reads that the question's schema didn't show (taken
    # from the history, or remembered): the correction sees it too, so a
    # hint such as "Closest columns: GENERAL_REL" has a table to point at.
    schema, added = catalog.tables_missing_from(schema, sql, question)
    if added:
        logger.info("\n[schema] Added to the correction (used by the SQL, not in "
                    f"the question's schema): {', '.join(sorted(added))}")

    logger.info("\n[agent] Asking Ollama to correct SQL...")

    try:
        corrected_sql = correct_sql(
            question, schema,
            _sql_for_correction(sql, generated_sql),
            _sanitize_sql_error_for_llm(str(failed)), correction_hint
        )

        logger.info("\n[corrected sql]")
        logger.info(corrected_sql)

        # The hint said nothing similar exists and the model agreed:
        # the data isn't in the schema. Same answer as when the first
        # attempt says so (a restricted column is still reported as
        # restricted).
        if classify_model_output(corrected_sql) == "not_available":
            raise _Finished(_not_available(question, security, sql, corrected=True))

        # Compare with every query tried so far - what the model first
        # wrote as well as the prepared SQL: that has the row limit (and
        # maybe rewrites) added, so it alone never matches and the failing
        # query would run again.
        if _normalise_sql(corrected_sql) in tried:
            logger.info("\n[agent] Correction produced the same SQL. Stopping.")
            raise _Finished(_error("I wasn't able to correct that query.", sql))
        tried.add(_normalise_sql(corrected_sql))

        # Re-run ALL the checks on the corrected SQL. A mistake in the SQL
        # (an alias it never defined, the same alias twice) can be corrected
        # again; anything else - a restricted table or column - ends it.
        prepared, corrected_withheld, retry = _prepare_sql(
            corrected_sql, security, catalog, table_retry=not last_round)
        if retry is not None:
            if retry.kind == "table":
                raise _Finished(_validation_failure(retry.reason, corrected_sql))
            raise _CorrectAgain(corrected_sql, _QueryMistake(retry.reason), withheld)
        corrected_sql = prepared
        withheld = withheld + corrected_withheld

        logger.info("\n[agent] Executing corrected SQL...")

        try:
            _check_before_running(corrected_sql, catalog)
        except _PRE_RUN_ERRORS as ex:
            if last_round:
                raise
            raise _CorrectAgain(corrected_sql, ex, withheld) from ex
        results, removed = _execute(corrected_sql, security)
        return corrected_sql, results, withheld + removed

    except (_Finished, _CorrectAgain):
        raise
    except RowScopeError as ex:
        logger.info(f"\n[security] Row scope could not be applied: {ex}")
        raise _Finished(_policy_block("policy", sql)) from ex
    except Exception as correction_error:
        logger.warning(f"\n[CORRECTION ERROR] {correction_error}")
        raise _Finished(_error("I couldn't correct that query.", sql)) from correction_error


def _correction_hint(sql, ex, security, catalog):
    """
    The hint for correct_sql() about why `sql` failed with `ex` ("" when
    there is none). Raises _Finished when the failure itself answers the
    request (a business word for a restricted column).
    """
    if isinstance(ex, PlaceholderError):
        return placeholder_hint(ex.placeholders)
    if isinstance(ex, AmbiguousColumnError):
        hint = ambiguous_column_hint(ex.found)
        logger.info("\n[sql] Unqualified column hint for the correction:")
        logger.info(hint.rstrip())
        return hint
    if isinstance(ex, _QueryMistake):
        return unresolved_hint(ex.reason)
    if isinstance(ex, JoinMismatchError):
        hint = join_mismatch_hint(ex.found)
        logger.info("\n[sql] Join hint for the correction:")
        logger.info(hint.rstrip())
        return hint
    if isinstance(ex, FanOutError):
        hint = fan_out_hint(ex.found)
        logger.info("\n[sql] Totals hint for the correction:")
        logger.info(hint.rstrip())
        return hint

    correction_hint = ""
    diagnosis = diagnose_sql_error(sql, ex, security, catalog.semantic)
    if diagnosis:
        logger.info(f"\n[sql] Error type: {diagnosis['error_type']}")
        logger.info(f"[sql] Invalid column: {diagnosis['column']}")

        if diagnosis.get("tables"):
            logger.info("[sql] Referenced tables:")
            for table in diagnosis["tables"]:
                logger.info(f"  {table}")

        if diagnosis["error_type"] == "invalid_column_alias_denied":
            match = diagnosis["matches"][0]
            logger.info(
                f"\n[security] Column "
                f"'{diagnosis['column']}' "
                f"maps to restricted column "
                f"'{match['table']}.{match['column']}'."
            )
            raise _Finished(_policy_block("restricted_data", sql))

        if diagnosis["error_type"] == "invalid_column_alias_authorised":
            match = next(
                item for item in diagnosis["matches"] if item["authorised"]
            )
            correction_hint = (
                "KNOWN COLUMN MAPPING\n"
                f"- {diagnosis['column']} -> "
                f"{match['table']}.{match['column']}\n"
                "Use the physical column in the corrected SQL.\n"
            )

    # A column that doesn't exist: name the table, its closest real
    # columns and its note, so the retry doesn't send the same SQL
    # back (see sql_diagnostics.missing_column_hint).
    if not correction_hint:
        correction_hint = missing_column_hint(
            sql, ex, catalog,
            unknown=ex.unknown if isinstance(ex, UnknownColumnError) else None)
        if correction_hint:
            logger.info("\n[sql] Missing column hint for the correction:")
            logger.info(correction_hint.rstrip())

    # A json/jsonb column used as text or a number: name the columns
    # and how to read them, so the retry fixes the right one instead
    # of stripping a correct ->> (see sql_diagnostics.py).
    if not correction_hint:
        correction_hint = json_correction_hint(sql, ex, catalog)
        if correction_hint:
            logger.info("\n[sql] JSON column hint for the correction:")
            logger.info(correction_hint.rstrip())

    return correction_hint


# ---------------------------------------------------------------------------
# Step 4: the answer, and the turn recorded in the conversation history
# ---------------------------------------------------------------------------
def _answer_from_results(question, sql, results, withheld, history,
                         domain_key, explain):
    """Explain (or list) the rows, record the turn, and build the result."""
    logger.info(f"[agent] {len(results)} row(s) returned.")

    # ---------------------------------------------------------
    # Every returned column was withheld. Don't ask the model to
    # explain empty rows: it reads them as "no match" and says the
    # record doesn't exist, which is wrong. The message neither
    # confirms nor denies that the record exists.
    # ---------------------------------------------------------
    if _all_withheld(results):
        logger.info("\n[security] Every result column was withheld.")
        return _policy_block("not_found_or_restricted", sql)

    if explain and results:
        logger.info("\n[agent] Asking Ollama to interpret the results...")

    # Remove the artificial row cap (MAX_ROWS) from the SQL supplied to
    # the explanation model so that it doesn't incorrectly attribute the
    # result to the user's question. How the cap is written ("LIMIT n" on
    # Postgres) is the engine's.
    explanation_sql = active_engine().strip_row_limit(sql, MAX_ROWS)

    if explain and not results:
        # No rows: a fixed answer, not an LLM call. Asked to explain an
        # empty result, the model padded it with troubleshooting advice
        # ("check the country code") that didn't apply.
        explanation = NO_ROWS_ANSWER
        logger.info("\n[answer]")
    elif explain:
        explanation = explain_results(
            question, explanation_sql, results, withheld=sorted(set(withheld)),
            row_cap=MAX_ROWS,
        )
        logger.info("\n[answer]")
    else:
        # explain=False (main.py --no-explain): the rows themselves, built
        # by code. Everything that protects the result - withheld columns,
        # the result policy - already ran in _execute().
        explanation = _results_without_explanation(results, withheld)
        logger.info("\n[answer] (explanation skipped)")
    logger.info(explanation)

    history.append({
        "question": question,
        "sql": explanation_sql,
        "answer": explanation,
        # What the next SQL prompt sees instead of the prose answer.
        # Built from the rows after the result policy, so withheld
        # columns never reach it.
        "result_summary": summarise_result(
            results,
            sample_rows=HISTORY_SAMPLE_ROWS,
            max_value_chars=HISTORY_VALUE_CHARS,
            max_chars=HISTORY_SUMMARY_CHARS,
            row_cap=MAX_ROWS,
            withheld=sorted(set(withheld)),
        ),
        "domain": domain_key,
        "row_count": len(results),
    })

    if len(history) > MAX_HISTORY_TURNS:
        del history[:-MAX_HISTORY_TURNS]

    if withheld:
        # The query ran, but without the restricted columns. Report it
        # with a "fields withheld" tag so the guardrail is visible.
        # blocked stays False: the question WAS answered.
        return _result(
            f"{explanation}\n\n_{WITHHELD_NOTE}_", explanation_sql,
            reason="policy", rule=WITHHELD_RULE, label=WITHHELD_LABEL,
            row_count=len(results),
        )

    return _result(explanation, explanation_sql, row_count=len(results))
