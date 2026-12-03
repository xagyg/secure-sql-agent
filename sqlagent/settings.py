# Copyright (c) 2026 Brad Long
# Author: Brad Long
#
# Runtime settings: config/settings/*.yaml
#
#   databases.yaml   which databases exist and how to reach them
#                    (loaded by sqlagent/databases.py)
#   llm.yaml         the Ollama server and model
#   api.yaml         public demo API: CORS, rate limits, concurrency, timeouts
#   query.yaml       limits applied to every generated query
#   retrieval.yaml   which authorised tables are shown to the LLM per
#                    question: Domain of Discourse routing, table matching
#   repl.yaml        the local command-line REPL (main.py)
#
# Precedence, highest first:
#   1. an environment variable (the names in ENV_OVERRIDES below - the
#      same names the project always used, so run scripts and deployments
#      keep working)
#   2. the YAML file
#   3. the default in the model below
#
# An environment variable that is set but empty counts as unset.
#
# Secrets are never stored in these files. A setting ending in _env names
# the environment variable that holds the secret (e.g. password_env:
# PG_PASSWORD), and a literal password/username key is rejected, so the
# file documents where the secret comes from without being able to hold
# it.
#
# Fail closed: a missing or invalid file, an unknown key, a value out of
# range or an override that doesn't parse raises SettingsError and
# startup stops. The folder can be moved with SQLAGENT_SETTINGS_DIR.

import logging
import os
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)

from sqlagent.config_files import (
    CONFIG_DIR,
    ConfigFileError,
    format_validation_error,
    load_yaml,
)

logger = logging.getLogger(__name__)


DEFAULT_SETTINGS_DIR = CONFIG_DIR / "settings"

# Keys that would hold a secret. Rejected anywhere in a settings file.
SECRET_KEYS = {"password", "username", "secret", "token", "api_key"}


class SettingsError(ConfigFileError):
    """A settings file is missing or invalid, or an override doesn't parse."""


def settings_dir():
    return Path(os.environ.get("SQLAGENT_SETTINGS_DIR") or DEFAULT_SETTINGS_DIR)


def reject_secret_keys(data, where=""):
    """Raise ValueError if a mapping (at any depth) has a secret key."""
    if isinstance(data, dict):
        for key, value in data.items():
            path = f"{where}.{key}" if where else str(key)
            if str(key).lower() in SECRET_KEYS:
                raise ValueError(
                    f"{path}: secrets are never stored in configuration files; "
                    f"name the environment variable instead ({key}_env: VAR_NAME)")
            reject_secret_keys(value, path)
    elif isinstance(data, list):
        for i, value in enumerate(data):
            reject_secret_keys(value, f"{where}[{i}]")


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


def _env_secret(name):
    return os.environ.get(name) if name else None


# ---------------------------------------------------------------------------
# llm.yaml
# ---------------------------------------------------------------------------

class LlmSettings(_Strict):
    host: str = Field("http://localhost:11434", min_length=1)
    model: str = Field(..., min_length=1)
    # Basic auth for a tunnelled Ollama (e.g. ngrok). The values come from
    # these environment variables; with either unset, no auth is sent.
    username_env: str | None = "OLLAMA_USERNAME"
    password_env: str | None = "OLLAMA_PASSWORD"
    connect_timeout: float = Field(10, gt=0, le=300)
    read_timeout: float = Field(120, gt=0, le=3600)
    # Earlier questions/answers sent with each new question.
    history_turns: int = Field(3, ge=0, le=50)
    # Each earlier turn carries a compact summary of its result, not the
    # full answer: this many sample rows, values cut to history_value_chars
    # and the whole summary to history_summary_chars.
    history_sample_rows: int = Field(3, ge=0, le=20)
    history_value_chars: int = Field(40, ge=8, le=500)
    history_summary_chars: int = Field(400, ge=50, le=4000)
    # How many of those turns (the most recent) also carry their SQL.
    # 0 sends none; a value above history_turns just means all of them.
    history_sql_turns: int = Field(1, ge=0, le=50)
    # The correction prompt shows the SQL that failed. When the prepared
    # SQL is longer than this (e.g. SELECT * expanded to every column),
    # the model's own, shorter SQL is shown instead, so one long rewrite
    # can't push the correction past the read timeout.
    correction_sql_chars: int = Field(4000, ge=500)
    # Rows shown to the model when it explains a result, and the longest
    # value shown. The full row count is always stated. 100 rows x 16
    # columns of indented JSON (~12,500 tokens) once crowded the question
    # and the row count out of the prompt.
    explain_rows: int = Field(50, ge=1, le=1000)
    explain_value_chars: int = Field(300, ge=20)
    # ... and the most characters of rows (~4 characters a token); rows
    # are added until either limit is reached, always at least one.
    explain_result_chars: int = Field(8000, ge=500)
    # Sent to Ollama with every request (its "options"); None leaves the
    # model's own default. temperature 0 and a fixed seed make the same
    # prompt give the same SQL, so two runs can be compared. num_ctx is
    # the context window in tokens and takes precedence over the Ollama
    # app's setting (used only when this is None); a longer prompt is
    # cut without an error, so set it here.
    temperature: float | None = Field(None, ge=0, le=2)
    seed: int | None = None
    num_ctx: int | None = Field(None, ge=512, le=1_048_576)
    # Print each call's token counts and times ([llm] lines).
    log_tokens: bool = True
    # Print the detail behind some log lines: each link table kept and
    # dropped with its score, and each SQL example chosen with its score.
    verbose: bool = False
    # The SQL prompt carries at most this many of the database's SQL
    # examples: those whose tables are in the question's schema and whose
    # words are in the question first. 0 sends every example.
    sql_examples_max: int = Field(5, ge=0)
    headers: dict[str, str] = Field(default_factory=dict)

    @field_validator("headers")
    @classmethod
    def _no_auth_header(cls, value):
        for name in value:
            if name.lower() in ("authorization", "proxy-authorization", "cookie"):
                raise ValueError(
                    f"header '{name}' would hold a secret; use username_env/password_env")
        return value

    def username(self):
        return _env_secret(self.username_env)

    def password(self):
        return _env_secret(self.password_env)


# ---------------------------------------------------------------------------
# api.yaml
# ---------------------------------------------------------------------------

class RateLimits(_Strict):
    session_per_minute: int = Field(4, ge=1)
    session_per_day: int = Field(40, ge=1)
    ip_per_minute: int = Field(10, ge=1)
    ip_per_day: int = Field(150, ge=1)


class ApiSettings(_Strict):
    allowed_origins: list[str] = Field(default_factory=list)
    trusted_proxy_hops: int = Field(1, ge=0, le=5)
    max_question_chars: int = Field(300, ge=1, le=5000)
    rate_limits: RateLimits = Field(default_factory=RateLimits)
    max_concurrency: int = Field(1, ge=1, le=64)
    agent_timeout: float = Field(120, gt=0, le=3600)
    queue_wait: float = Field(5, ge=0, le=600)
    max_slot_hold: float = Field(150, gt=0, le=7200)
    max_sessions: int = Field(2000, ge=1)
    audit_log: Path = Path("audit.log")
    unavailable_message: str = Field(
        "The demo is not currently available.", min_length=1)

    @field_validator("allowed_origins")
    @classmethod
    def _origins(cls, value):
        cleaned = [o.strip() for o in value if o and o.strip()]
        for origin in cleaned:
            if origin == "*" or "*" in origin:
                raise ValueError("wildcard origins are not allowed; list each origin")
            if not origin.startswith(("http://", "https://")):
                raise ValueError(f"'{origin}' must start with http:// or https://")
        return cleaned

    @model_validator(mode="after")
    def _slot_hold(self):
        if self.max_slot_hold < self.agent_timeout:
            raise ValueError("max_slot_hold must be at least agent_timeout")
        return self


# ---------------------------------------------------------------------------
# query.yaml
# ---------------------------------------------------------------------------

class QuerySettings(_Strict):
    statement_timeout_seconds: int = Field(10, ge=1, le=300)
    max_rows: int = Field(1000, ge=1, le=100_000)
    max_result_bytes: int = Field(5_000_000, ge=1_000, le=100_000_000)
    # Most values one row-scope dimension may resolve to for one user
    # (security_policy.py). Above it the user's context isn't built.
    max_scope_values: int = Field(1000, ge=1, le=10_000)
    # Check every column the SQL names against the role's catalog before
    # running it; a column that isn't there goes straight to correction
    # (sql_diagnostics.find_unknown_columns).
    check_columns: bool = True
    # Before a query runs, check each column = column comparison against
    # the foreign keys: two key columns that hold different kinds of id
    # (businessentityid = addressid) go to correction, with the columns
    # that do match (sql_diagnostics.find_mismatched_joins).
    check_joins: bool = True
    # SUM / COUNT / AVG over a table joined to two tables with many rows
    # per row of it (product -> purchase lines and sales lines) repeats
    # rows and inflates the totals: sent to correction, told to total
    # each table first (sql_diagnostics.find_fan_out).
    check_fan_out: bool = True
    # How many more corrections a correction gets when it fails a check
    # made before running it (a join on unrelated columns, an alias it
    # never defined, a column that doesn't exist). Nothing has reached the
    # database by then. 0 = one correction in all, as before.
    pre_run_corrections: int = Field(1, ge=0, le=2)


# ---------------------------------------------------------------------------
# retrieval.yaml
# ---------------------------------------------------------------------------

class Weights(_Strict):
    what: float = Field(0.45, ge=0, le=1)
    where: float = Field(0.35, ge=0, le=1)
    who: float = Field(0.20, ge=0, le=1)

    @model_validator(mode="after")
    def _sum(self):
        total = self.what + self.where + self.who
        if abs(total - 1.0) > 0.001:
            raise ValueError(f"weights must add up to 1 (they add up to {total:g})")
        return self


class TableMatch(_Strict):
    full_name: int = Field(20, ge=1)
    partial_name: int = Field(5, ge=0)
    column: int = Field(3, ge=0)
    # Per word of a multi-word name, alias, term or domain alias typed
    # side by side in the question. 0 turns the bonus off.
    adjacent_phrase: int = Field(10, ge=0)

    @model_validator(mode="after")
    def _order(self):
        if not self.full_name > self.partial_name >= self.column:
            raise ValueError("expected full_name > partial_name >= column")
        return self


class TypoCorrection(_Strict):
    enabled: bool = True
    min_score: int = Field(85, ge=50, le=100)
    min_length: int = Field(5, ge=3)
    margin: int = Field(3, ge=0, le=50)
    same_first_letter: bool = True
    # An English word at least this common (wordfreq Zipf frequency) is
    # never corrected. 0 turns the check off.
    common_word_zipf: float = Field(3.0, ge=0, le=8)


class DomainRouting(_Strict):
    weights: Weights = Field(default_factory=Weights)
    sticky_bonus: float = Field(0.10, ge=0, le=1)
    weak_evidence_follow_up: bool = True
    explicit_domain_points: int = Field(40, ge=0)
    where_phrase_points: int = Field(10, ge=0)
    min_domain_score: float = Field(0.25, ge=0, le=1)
    blend_margin: float = Field(0.15, ge=0, le=1)
    # Search the top two domains together when they are within
    # blend_margin. Off: always use the top domain only.
    blend: bool = True
    allow_who_tag: bool = False


class RelationshipWalk(_Strict):
    # A table that more than this many other tables point at (Odoo's
    # res_company, res_users) is a hub: it is included, and the walk
    # follows its own foreign keys outward, but does not fan out to the
    # tables that point at it. 0 turns hub detection off.
    hub_threshold: int = Field(15, ge=0)
    # A table the question names that sits outside the chosen domain:
    #   walk  add it and walk its relationships (the original behaviour)
    #   add   add it, without walking its relationships
    #   note  log it only; the domain's schema is used as is
    named_outside_domain: Literal["walk", "add", "note"] = "add"
    # Such a table is left out when every word of the phrase naming it
    # belongs to one domain table's name, label or aliases: "order" alone
    # (an alias of sale_order, and part of purchase_order) is read as
    # purchase_order from Purchasing, but "sales order" names sale_order.
    # Words spread over several domain tables don't count, a phrase of two
    # or more words typed out in full always names its table, and filler
    # words ("of") are ignored. Off: any full-name match counts.
    named_outside_domain_distinct: bool = True
    # At most this many link tables (named_outside_domain: add) per
    # question, the best matches to the question first, then the
    # narrowest. 0: no limit.
    link_tables_max: int = Field(5, ge=0)
    # When no table is named in full (a weak match), the domain's fallback
    # tables are used, plus at most this many of the best weak matches,
    # without a relationship walk. 0: every weak match.
    weak_match_tables: int = Field(3, ge=0)


class SchemaText(_Strict):
    # How the schema is written into the SQL prompt. Every line is sent on
    # every question, so it decides most of the prompt's size.
    # Supporting tables - every table the question doesn't name (by table
    # name, label, alias or term): those reached through a relationship
    # and those matched only on a column word - with more columns than
    # this show only the columns
    # that matter: keys used by the shown relationships, columns with a
    # label/description/alias, columns a term uses, columns the question
    # names, and name/code/state/active. 0 shows every column.
    supporting_table_columns: int = Field(10, ge=0)
    # Short type names ("varchar", "timestamp") instead of PostgreSQL's
    # long ones ("character varying", "timestamp without time zone").
    compact_types: bool = True
    # NULL / NOT NULL after each column. Rarely matters for a query and
    # costs a few tokens on every line.
    show_nullability: bool = False


class RetrievalSettings(_Strict):
    domains: DomainRouting = Field(default_factory=DomainRouting)
    table_match: TableMatch = Field(default_factory=TableMatch)
    typo_correction: TypoCorrection = Field(default_factory=TypoCorrection)
    relationships: RelationshipWalk = Field(default_factory=RelationshipWalk)
    schema_text: SchemaText = Field(default_factory=SchemaText)


# ---------------------------------------------------------------------------
# repl.yaml
# ---------------------------------------------------------------------------

class SqlFormat(_Strict):
    """How rewritten SQL is laid out in the console log (sqlglot's pretty
    options; see sql_display.py). Display only: the SQL that runs is not
    changed."""
    pretty: bool = True
    layout: Literal["compact", "sqlglot"] = "compact"
    pad: int = Field(4, ge=0, le=16)
    indent: int = Field(4, ge=0, le=16)
    leading_comma: bool = False
    max_text_width: int = Field(80, ge=20, le=1000)


class ReplSettings(_Strict):
    user: str = Field("local", min_length=1)
    # The table shown instead of the LLM's explanation (--no-explain): at
    # most table_rows rows, each value cut to table_value_chars.
    table_rows: int = Field(20, ge=1, le=10_000)
    table_value_chars: int = Field(40, ge=8, le=1000)
    sql_format: SqlFormat = Field(default_factory=SqlFormat)


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------

SECTIONS = {
    "llm": LlmSettings,
    "api": ApiSettings,
    "query": QuerySettings,
    "retrieval": RetrievalSettings,
    "repl": ReplSettings,
}


def _comma_list(text):
    return [part.strip() for part in text.split(",") if part.strip()]


# Environment variable -> (section, dotted key[, parser]).
ENV_OVERRIDES = {
    "OLLAMA_HOST":                  ("llm", "host"),
    "OLLAMA_MODEL":                 ("llm", "model"),
    "OLLAMA_CONNECT_TIMEOUT":       ("llm", "connect_timeout"),
    "OLLAMA_READ_TIMEOUT":          ("llm", "read_timeout"),
    "SQLAGENT_VERBOSE":             ("llm", "verbose"),
    "DEMO_ALLOWED_ORIGIN":          ("api", "allowed_origins", _comma_list),
    "DEMO_TRUSTED_PROXY_HOPS":      ("api", "trusted_proxy_hops"),
    "DEMO_MAX_QUESTION_CHARS":      ("api", "max_question_chars"),
    "DEMO_SESSION_RPM":             ("api", "rate_limits.session_per_minute"),
    "DEMO_SESSION_RPD":             ("api", "rate_limits.session_per_day"),
    "DEMO_IP_RPM":                  ("api", "rate_limits.ip_per_minute"),
    "DEMO_IP_RPD":                  ("api", "rate_limits.ip_per_day"),
    "DEMO_MAX_CONCURRENCY":         ("api", "max_concurrency"),
    "DEMO_AGENT_TIMEOUT":           ("api", "agent_timeout"),
    "DEMO_QUEUE_WAIT":              ("api", "queue_wait"),
    "DEMO_MAX_SLOT_HOLD":           ("api", "max_slot_hold"),
    "DEMO_MAX_SESSIONS":            ("api", "max_sessions"),
    "DEMO_AUDIT_LOG":               ("api", "audit_log"),
    "PG_STATEMENT_TIMEOUT_SECONDS": ("query", "statement_timeout_seconds"),
    "SQLAGENT_USER":                ("repl", "user"),
}


class Settings(_Strict):
    llm: LlmSettings
    api: ApiSettings
    query: QuerySettings
    retrieval: RetrievalSettings
    repl: ReplSettings
    source: Path
    overridden: tuple[str, ...] = ()

    @model_validator(mode="after")
    def _cross_checks(self):
        # An abandoned request's query keeps running after the API gives
        # up on it, so the database timeout must end it first.
        if self.query.statement_timeout_seconds >= self.api.agent_timeout:
            raise ValueError(
                "query.statement_timeout_seconds must be below api.agent_timeout")
        return self


def _set_dotted(data, dotted, value):
    keys = dotted.split(".")
    for key in keys[:-1]:
        child = data.get(key)
        if not isinstance(child, dict):
            child = data[key] = {}
        data = child
    data[keys[-1]] = value


def _load_section(folder, name):
    path = folder / f"{name}.yaml"
    if not path.is_file():
        raise SettingsError(f"settings file not found: {path}")
    try:
        data = load_yaml(path)
        reject_secret_keys(data)
    except ConfigFileError as ex:
        raise SettingsError(str(ex)) from ex
    except ValueError as ex:
        raise SettingsError(f"{path}: {ex}") from ex
    return path, data


def load_settings(folder=None, environ=None):
    """Read, override and validate every settings file. No caching."""
    folder = Path(folder or settings_dir())
    environ = os.environ if environ is None else environ

    raw, paths = {}, {}
    for name in SECTIONS:
        paths[name], raw[name] = _load_section(folder, name)

    overridden = []
    for var, (section, dotted, *parser) in ENV_OVERRIDES.items():
        value = environ.get(var)
        if value is None or not value.strip():
            continue
        value = parser[0](value) if parser else value.strip()
        _set_dotted(raw[section], dotted, value)
        overridden.append(var)

    sections = {}
    for name, model in SECTIONS.items():
        try:
            sections[name] = model.model_validate(raw[name])
        except ValidationError as ex:
            message = format_validation_error(paths[name], ex)
            if overridden:
                message += ("\n  (environment overrides in effect: "
                            + ", ".join(overridden) + ")")
            raise SettingsError(message) from ex

    try:
        return Settings(source=folder, overridden=tuple(overridden), **sections)
    except ValidationError as ex:
        raise SettingsError(format_validation_error(folder, ex)) from ex


@lru_cache(maxsize=1)
def get_settings():
    """The settings this process runs with, read once and logged."""
    settings = load_settings()
    note = (f"; from environment: {', '.join(settings.overridden)}"
            if settings.overridden else "")
    logger.info(f"[settings] {settings.source}{note}")
    return settings
