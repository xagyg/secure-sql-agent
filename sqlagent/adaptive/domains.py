# Copyright (c) 2026 Brad Long
# Author: Brad Long
#
# Domains of Discourse (DoD).
#
# The whole (security-filtered) schema is the agent's Universe of
# Discourse (UoD). A Domain of Discourse is a named subset of it - Sales,
# Purchasing, HR, ... - plus the words that point towards it.
#
# For each question the agent works out WHICH domain it is about, using
# three signals:
#
#   Who   - the user's roles (from the SecurityContext, or a [who=...] tag
#           in the demo), matched to each domain's role affinities.
#   What  - the question itself: does it name the domain ("in purchasing")
#           and how well do the domain's tables match its words?
#   Where - where the user is asking from, given as a [where=...] tag at
#           the end of the question, e.g. "[where=financials data entry]".
#
# The chosen domain only changes WHERE the schema search starts. It never
# changes what the user may see: the catalog is already filtered by the
# SecurityContext, a domain table the role can't access simply isn't in
# it, and every ABC still runs on the generated SQL.
#
# Everything here is deterministic. The LLM never chooses the domain.

import fnmatch
import logging
import re
from dataclasses import dataclass, field

from sqlagent.controls.security_utils import full_table_name, is_pattern
from sqlagent.adaptive.text_match import (
    FULL_NAME_MATCH,
    GENERIC_TERMS,
    adjacent_phrase_points,
    phrase_matches,
    tokenize,
)
from sqlagent.settings import get_settings

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Domain definitions
# ---------------------------------------------------------------------------
# The domains, role_aliases (friendly names for role codes) and
# function_aliases (screen codes such as PUR0410) are part of the semantic
# model: config/databases/northwind/semantic/domains.yaml documents each key.
# The resolver reads them from catalog.semantic, or from the arguments, as
# plain dicts:
#
#   domains           key -> {label, aliases, tables, roles, where, hops,
#                             fallback_tables}
#
# tables and fallback_tables take exact names or wildcard patterns
# ("sales.*", "production.product*"). A pattern is expanded against the
# security-filtered catalog in refresh(), so it only ever covers tables
# the role is authorised for.
#   role_aliases      role -> set of friendly names
#   function_aliases  CODE -> set of location names

# ---------------------------------------------------------------------------
# Tuning
# ---------------------------------------------------------------------------
# The values are set under domains: in config/settings/retrieval.yaml (how
# to tune them, and the validation applied). Why each one exists and how
# it is used is explained here.

_ROUTING = get_settings().retrieval.domains

# Signal weights for What (tables, aliases, terms and domains the question
# names), Where (a [where=...] tag, screen code or location phrase) and
# Who (the asker's role affinity). When a signal is absent (no [where=...]
# tag, say) its weight is shared among the signals that are present, so
# questions without a tag aren't penalised. See DomainResolver.resolve().
WEIGHT_WHAT = _ROUTING.weights.what
WEIGHT_WHERE = _ROUTING.weights.where
WEIGHT_WHO = _ROUTING.weights.who

# Bonus for the domain used on the previous turn, so follow-ups such as
# "and which of those were late?" stay in the same area.
STICKY_BONUS = _ROUTING.sticky_bonus

# Weak evidence never moves a conversation. When the question names no
# table (in full or by alias) and no domain, and there is no [where=...]
# tag, the only What signal is column words ("phone") or partial names.
# Normalising would still turn that into "what 1.00" and outvote the
# sticky bonus, so e.g. "What is Maria's phone number?" after a question
# about customers jumped to Purchasing (suppliers.phone) because
# customers.phone is hidden from the role. With weak evidence and a
# previous domain, the agent stays in the previous domain instead.
WEAK_EVIDENCE_FOLLOW_UP = _ROUTING.weak_evidence_follow_up

# A question that names the domain ("in purchasing") is worth two tables
# named in full (FULL_NAME_MATCH in text_match.py), so it beats any single
# table match.
EXPLICIT_DOMAIN_POINTS = _ROUTING.explicit_domain_points

# Points per word of a matched location phrase. Longer, more specific
# phrases ("purchase order entry") beat single words ("entry").
WHERE_PHRASE_POINTS = _ROUTING.where_phrase_points

# Decision rule.
MIN_DOMAIN_SCORE = _ROUTING.min_domain_score   # below this, no domain: search the whole UoD
BLEND_MARGIN = _ROUTING.blend_margin           # top two closer than this: use both domains
BLEND = _ROUTING.blend                         # off: always the top domain only

# Demo only: lets the person asking set Who with "[who=buyer]". This
# affects ROUTING only - never authorisation, which always comes from the
# authenticated SecurityContext. Turn off in any real deployment.
ALLOW_WHO_TAG = _ROUTING.allow_who_tag

_TAG_PATTERN = re.compile(r"\[\s*(where|who)\s*=\s*([^\]\[]{1,80})\]", re.IGNORECASE)
# "[explain]": explain this question's result even when explanations are
# off (main.py --no-explain). Never sent to the LLM, like the other tags.
_EXPLAIN_TAG = re.compile(r"\[\s*explain\s*\]", re.IGNORECASE)


# ---------------------------------------------------------------------------
# Context tags
# ---------------------------------------------------------------------------

@dataclass
class QuestionContext:
    question: str                 # the question with tags removed
    where: str | None = None
    who: str | None = None
    explain: bool = False         # [explain]: explain even with --no-explain


def parse_context_tags(text):
    """
    Pull [where=...], [who=...] and [explain] tags out of a question.

    Returns a QuestionContext whose .question has the tags removed. The
    tags are only ever used for deterministic matching; they are never
    sent to the LLM or stored in the conversation history.
    """
    where = None
    who = None

    for match in _TAG_PATTERN.finditer(text):
        key = match.group(1).lower()
        value = " ".join(match.group(2).split())
        if not value:
            continue
        if key == "where":
            where = value
        elif key == "who" and ALLOW_WHO_TAG:
            who = value

    explain = bool(_EXPLAIN_TAG.search(text))
    text = _EXPLAIN_TAG.sub(" ", text)
    question = " ".join(_TAG_PATTERN.sub(" ", text).split())
    return QuestionContext(question=question, where=where, who=who,
                           explain=explain)


# ---------------------------------------------------------------------------
# Decision
# ---------------------------------------------------------------------------

@dataclass
class DomainScore:
    key: str
    label: str
    what: float = 0.0     # normalised 0..1
    where: float = 0.0    # normalised 0..1
    who: float = 0.0      # 0..1 (affinity, not normalised)
    sticky: bool = False
    total: float = 0.0


@dataclass
class DomainDecision:
    domains: list = field(default_factory=list)   # chosen domain keys
    labels: dict = field(default_factory=dict)    # key -> label, for display
    mode: str = "none"        # "single" | "blended" | "follow_up" | "none"
    scores: list = field(default_factory=list)    # DomainScore, best first
    signals: dict = field(default_factory=dict)   # which signals were present

    @property
    def label(self):
        return " + ".join(self.labels.get(k, k) for k in self.domains) or None

    def summary(self):
        """One line for the console / audit log."""
        if not self.domains:
            return "no domain - searching the whole schema"

        def fmt(s):
            return (f"{s.label} {s.total:.2f} "
                    f"(what {s.what:.2f}, where {s.where:.2f}, who {s.who:.2f}"
                    f"{', sticky' if s.sticky else ''})")

        chosen = [s for s in self.scores if s.key in self.domains]
        others = [s for s in self.scores if s.key not in self.domains and s.total > 0]
        mode = self.mode
        if self.signals.get("weak_evidence"):
            mode += " (weak evidence - staying in previous domain)"
        text = f"{mode}: " + "; ".join(fmt(s) for s in chosen)
        if others:
            text += f" | runner-up: {fmt(others[0])}"
        return text


class DomainResolver:
    """
    Scores every domain against Who / What / Where and picks the target.

    Uses the catalog's own tokenizer and table scoring, so a domain
    "matches" a question in exactly the same way a table does.
    """

    def __init__(self, catalog, domains=None, role_aliases=None,
                 function_aliases=None):
        self.catalog = catalog
        semantic = getattr(catalog, "semantic", None)
        self.domains = (
            domains if domains is not None
            else (semantic.domains if semantic else {}))
        self.role_aliases = (
            role_aliases if role_aliases is not None
            else (semantic.role_aliases if semantic else {}))
        self.function_aliases = (
            function_aliases if function_aliases is not None
            else (semantic.function_aliases if semantic else {}))
        self.domain_tables = {}      # key -> set of full table names
        self.domain_fallbacks = {}   # key -> set of full table names
        # The database's own setting (semantic retrieval: blend) wins
        # over retrieval.yaml's.
        overrides = getattr(semantic, "retrieval", None) or {}
        self.blend = overrides.get("blend", BLEND)
        self.refresh()

    # -- setup ---------------------------------------------------------

    def refresh(self):
        """Map each domain's table names onto the loaded (authorised)
        catalog. Call after catalog.refresh()."""
        def resolve(names, key, what):
            found = set()
            for table in names:
                if is_pattern(table):
                    # "sales.*": every authorised table that matches.
                    # Matched against the filtered catalog, so a pattern
                    # can never reach a table the role can't see.
                    pattern = full_table_name(table.strip()).lower()
                    matches = {
                        name for name in self.catalog.tables
                        if fnmatch.fnmatchcase(name.lower(), pattern)
                    }
                    if matches:
                        found |= matches
                    else:
                        logger.info(f"[domain] {key}: {what} pattern '{pattern}' "
                                    "matches no available table - skipped")
                    continue
                match = self.catalog.resolve_table_name(table)
                if match:
                    found.add(match)
                else:
                    logger.info(f"[domain] {key}: {what} '{full_table_name(table)}' "
                                "not available - skipped")
            return found

        self.domain_tables = {}
        self.domain_fallbacks = {}
        for key, domain in self.domains.items():
            self.domain_tables[key] = resolve(domain["tables"], key, "table")
            self.domain_fallbacks[key] = resolve(
                domain.get("fallback_tables", ()), key, "fallback table")

        usable = [k for k, t in self.domain_tables.items() if t]
        logger.info(f"[domain] {len(usable)} domain(s) available: {', '.join(usable) or 'none'}")

    # -- matching helpers ----------------------------------------------

    def _tok(self, text):
        return tokenize(text)

    def _phrase_matches(self, phrase, terms):
        return phrase_matches(phrase, terms)

    @staticmethod
    def _phrase_len(phrase):
        return len([p for p in re.split(r"[_\s]+", phrase) if p])

    def _canonical_roles(self, roles, who_text):
        """Security roles (exact, case-insensitive) plus any role the
        [who=...] tag names, by role name or role alias."""
        canonical = {r.lower() for r in roles}

        if who_text:
            terms = self._tok(who_text)
            known = set(self.role_aliases)
            for domain in self.domains.values():
                known |= set(domain.get("roles", {}))
            for role in known:
                names = {role} | self.role_aliases.get(role, set())
                if any(self._phrase_matches(n, terms) for n in names):
                    canonical.add(role.lower())

        return canonical

    def _where_terms(self, where_text):
        """Tokenise the location, expanding a function code (PUR0410) to
        its friendly names first."""
        text = where_text
        for code, names in self.function_aliases.items():
            if where_text.strip().lower() == code.lower():
                text = " ".join(n.replace("_", " ") for n in names)
                break
        return self._tok(text)

    # -- scoring -------------------------------------------------------

    def resolve(self, question, roles=(), where=None, who=None,
                previous_domain=None):
        """
        The Domain of Discourse for a question: score every domain the
        user can see on What (the question's words), Where (the [where=]
        tag) and Who (the user's roles, or [who=]), then choose one domain,
        two close ones (blended), the previous one (a follow-up), or none
        (the whole schema).
        """
        q_terms, where_terms = self._signal_terms(question, where)
        role_set = self._canonical_roles(roles, who)

        # Score every authorised table against the question once.
        table_scores = self._table_scores(q_terms, question)
        where_table_scores = self._table_scores(where_terms) if where_terms else {}
        where_phrases = self._matched_where_phrases(where_terms)

        raw = {}
        named_domain = False   # the question names a domain ("in purchasing")
        for key, domain in self.domains.items():
            tables = self.domain_tables.get(key)
            if not tables:
                continue   # nothing this user can see in that domain
            what, named = self._what_score(domain, tables, q_terms, table_scores,
                                           question)
            named_domain = named_domain or named
            where_score = self._where_score(domain, tables, where_terms,
                                            where_phrases, where_table_scores)
            raw[key] = (what, where_score, self._who_score(domain, role_set))

        if not raw:
            return DomainDecision(signals={})

        scores, present, active = self._rank(raw, previous_domain)
        decision = DomainDecision(
            scores=scores, signals=present,
            labels={k: d["label"] for k, d in self.domains.items()})

        # Strong evidence: a table named in full or by alias (any
        # authorised table, inside a domain or not), a domain named, or a
        # matched location.
        strong = (
            named_domain
            or present["where"]
            or max(table_scores.values(), default=0) >= FULL_NAME_MATCH
        )
        self._choose(decision, active, strong, previous_domain, raw)
        return decision

    # -- the three signals ---------------------------------------------

    def _signal_terms(self, question, where):
        """(question terms, [where=] terms). The catalog's question words
        include typo corrections ("purchsing" -> "purchasing"), so routing
        and schema search see the same words. Location names keep words
        like "records" or "details" that are generic in a question, so
        GENERIC_TERMS isn't removed from the where terms."""
        question_terms = getattr(self.catalog, "question_terms", None)
        q_terms = (question_terms(question) if question_terms
                   else self._tok(question) - GENERIC_TERMS)
        where_terms = self._where_terms(where) if where else set()
        return q_terms, where_terms

    def _table_scores(self, terms, question=None):
        """{table: score} for every authorised table against `terms`.
        With the question, a multi-word name typed side by side scores
        the adjacent-phrase bonus too (SchemaCatalog.name_score)."""
        return {
            name: self.catalog.score_table(table, terms, question)
            for name, table in self.catalog.tables.items()
        }

    def _matched_where_phrases(self, where_terms):
        """
        The location phrases the [where=] tag matches. A phrase that is
        part of a longer matched phrase is dropped, so "purchase order
        entry" counts for Purchasing, not also as "order entry" for Sales.
        """
        if not where_terms:
            return {}
        matched = {
            phrase
            for domain in self.domains.values()
            for phrase in set(domain.get("where", ())) | set(domain["aliases"])
            if self._phrase_matches(phrase, where_terms)
        }
        words = {p: set(re.split(r"[_\s]+", p.lower())) for p in matched}
        return {
            p for p in matched
            if not any(words[p] < words[q] for q in matched)
        }

    def _what_score(self, domain, tables, q_terms, table_scores,
                    question=None):
        """
        (What score, whether the question names the domain): the domain's
        best-matching tables plus an explicit mention. Top table counts
        fully, 2nd half, 3rd a quarter, so a big domain can't win just by
        having lots of weak matches. A domain alias of two or more words
        typed side by side ("accounts payable") adds the adjacent-phrase
        bonus on top of the explicit mention.
        """
        ranked = sorted((table_scores[t] for t in tables), reverse=True)[:3]
        what = sum(s * w for s, w in zip(ranked, (1.0, 0.5, 0.25)))
        named_by = [a for a in domain["aliases"] if self._phrase_matches(a, q_terms)]
        named = bool(named_by)
        if named:
            what += EXPLICIT_DOMAIN_POINTS
            what += adjacent_phrase_points(named_by, question)
        return what, named

    def _where_score(self, domain, tables, where_terms, where_phrases,
                     where_table_scores):
        """The longest location phrase this domain owns. If the tag
        matched no phrase anywhere, fall back to the tables it names
        (e.g. "[where=shippers]")."""
        if where_phrases:
            own = where_phrases & (set(domain.get("where", ())) | set(domain["aliases"]))
            if own:
                return WHERE_PHRASE_POINTS * max(self._phrase_len(p) for p in own)
            return 0.0
        if where_terms:
            return max((where_table_scores[t] for t in tables), default=0)
        return 0.0

    @staticmethod
    def _who_score(domain, role_set):
        """The strongest affinity among the user's roles."""
        affinities = {r.lower(): v for r, v in domain.get("roles", {}).items()}
        return max((affinities.get(r, 0.0) for r in role_set), default=0.0)

    # -- ranking and the decision --------------------------------------

    def _rank(self, raw, previous_domain):
        """
        Normalise the raw (what, where, who) scores and weight the signals
        that are present. Returns (DomainScores best first, which signals
        were present, the sum of their weights - 0 when none was).
        """
        max_what = max(v[0] for v in raw.values())
        max_where = max(v[1] for v in raw.values())
        present = {
            "what": max_what > 0,
            "where": max_where > 0,
            "who": any(v[2] > 0 for v in raw.values()),
        }
        weights = {"what": WEIGHT_WHAT, "where": WEIGHT_WHERE, "who": WEIGHT_WHO}
        active = sum(w for k, w in weights.items() if present[k])

        scores = []
        for key, (what, where_score, who_score) in raw.items():
            s = DomainScore(
                key=key,
                label=self.domains[key]["label"],
                what=(what / max_what) if max_what else 0.0,
                where=(where_score / max_where) if max_where else 0.0,
                who=who_score,
                sticky=(key == previous_domain),
            )
            if active:
                s.total = (
                    weights["what"] * s.what
                    + weights["where"] * s.where
                    + weights["who"] * s.who
                ) / active
            if s.sticky:
                s.total += STICKY_BONUS
            scores.append(s)

        scores.sort(key=lambda s: s.total, reverse=True)
        return scores, present, active

    def _choose(self, decision, active, strong, previous_domain, raw):
        """Set decision.domains and decision.mode from its ranked scores."""
        if not active or (WEAK_EVIDENCE_FOLLOW_UP and not strong
                          and previous_domain in raw):
            # No signal at all ("now by month"), or only weak evidence
            # ("what is Maria's phone number?"). Stay where the
            # conversation already is, if anywhere.
            if previous_domain in raw:
                decision.domains = [previous_domain]
                decision.mode = "follow_up"
                if active:
                    decision.signals["weak_evidence"] = True
            return

        scores = decision.scores
        best = scores[0]
        if best.total < MIN_DOMAIN_SCORE:
            return   # too weak: the whole schema

        if self.blend and len(scores) > 1 \
                and best.total - scores[1].total < BLEND_MARGIN \
                and scores[1].total >= MIN_DOMAIN_SCORE:
            # Too close to call. At Northwind scale, just use both. On a
            # large ERP this is where the agent would ask the user which
            # area they mean.
            decision.domains = [best.key, scores[1].key]
            decision.mode = "blended"
        else:
            decision.domains = [best.key]
            decision.mode = "single"

    # -- schema scope --------------------------------------------------

    def scope(self, decision):
        """Tables, fallback tables and hop limit for a decision, or None
        when no domain was chosen."""
        if not decision.domains:
            return None
        tables, fallbacks, hops = set(), set(), 1
        for key in decision.domains:
            tables |= self.domain_tables.get(key, set())
            fallbacks |= self.domain_fallbacks.get(key, set())
            hops = max(hops, self.domains[key].get("hops", 1))
        return tables, fallbacks, hops
