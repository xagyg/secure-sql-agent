# Copyright (c) 2026 Brad Long
# Author: Brad Long
#
# Text matching shared by schema search (schema_catalog.py), domain
# routing (domains.py) and the restricted-column checks on questions
# (question_policy.py), so a word "matches" in exactly the same way in all
# three. Nothing here knows about security or the database.

import re

from sqlagent.settings import get_settings


# Everyday words that say nothing about WHICH table is wanted. They are
# ignored when matching a question to tables, so e.g. "show me Margaret's
# details" doesn't pull in order_details just because of the word
# "details". Keep this to generic words, never real table/column names.
GENERIC_TERMS = frozenset({
    "show", "list", "give", "get", "find", "tell", "display",
    "me", "all", "any", "the", "about", "their", "his", "her",
    "what", "who", "which", "whose", "how", "many", "much",
    "detail", "details", "info", "information", "data",
    "record", "records", "everything",
})

# Scores used to rank tables against a question (see
# SchemaCatalog.score_table). The values are set under table_match: in
# config/settings/retrieval.yaml. FULL_NAME_MATCH is also the line between
# a strong match (a table named in full or by alias) and a weak one (only
# partial names or column words), used by schema search and routing.
_POINTS = get_settings().retrieval.table_match
FULL_NAME_MATCH = _POINTS.full_name        # per name part, when EVERY part of the name matched
                                           # (e.g. "employees", or "order details" for order_details)
PARTIAL_NAME_MATCH = _POINTS.partial_name  # per name part, when only SOME parts matched
                                           # (e.g. just "order" for order_details)
COLUMN_MATCH = _POINTS.column              # per matching column-name word
ALIAS_MATCH = FULL_NAME_MATCH  # an alias (or label) counts as naming the table in full
TERM_MATCH = FULL_NAME_MATCH   # a business term ("shipped late") points at its table
ADJACENT_PHRASE = _POINTS.adjacent_phrase  # per word, when a phrase of two or more
                                           # words is typed side by side, in order
                                           # ("invoice match", not "match ... invoice")

# Words that never decide whether a phrase names something ("bill of
# materials", "terms and conditions"). They don't count towards a
# phrase's length either.
NAMING_FILLER = frozenset({
    "a", "an", "the", "of", "and", "or", "for", "to", "in", "on", "at",
    "by", "with", "from", "per",
})


def words(text):
    """
    The words of text in order, lowercase, with CamelCase/PascalCase
    split ("OrderDate" -> "order", "date"). No singulars and no length
    filter: tokenize() adds those.
    """
    text = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text)
    return re.findall(r"[A-Za-z0-9]+", text.lower())


def tokenize(text):
    """
    The set of word forms in text: lowercase, CamelCase split, words of
    two or more characters, plus a simple singular for plurals
    ("categories" -> "category", "addresses" -> "address",
    "orders" -> "order").
    """
    result = set()

    for token in words(text):
        if len(token) < 2:
            continue

        result.add(token)

        if token.endswith("ies") and len(token) > 4:
            result.add(token[:-3] + "y")

        elif token.endswith("ses") and len(token) > 4:
            result.add(token[:-2])

        elif (
            token.endswith("s")
            and not token.endswith("ss")
            and len(token) > 3
        ):
            result.add(token[:-1])

    return result


def phrase_parts(phrase):
    """
    The word forms of each part of a name or phrase, split on "_" and
    spaces: "order_details" -> [{"order"}, {"details", "detail"}].
    Parts with no usable word are dropped.
    """
    return [
        tokenize(part)
        for part in re.split(r"[_\s]+", phrase)
        if tokenize(part)
    ]


def phrase_matches(phrase, terms):
    """
    True when every word of the phrase is in terms (from tokenize()).
    "sales_rep" matches "sales rep", "sales reps" and "SalesRep".
    Used for table and column aliases, domain names and locations.
    """
    parts = phrase_parts(phrase)
    return bool(parts) and all(terms & forms for forms in parts)


def typed_in_full(phrase, question):
    """
    True if the question has the phrase's words in order, side by side:
    "stock_move" and "stock moves" for stock_move, "sales orders" for
    "sales order". Plurals count (tokenize()'s singulars).
    """
    wanted = [w for w in re.split(r"[_\s]+", phrase.lower()) if w]
    if not wanted:
        return False
    said = [tokenize(w) | {w} for w in words(question.replace("_", " "))]
    return any(
        all(wanted[i] in said[start + i] for i in range(len(wanted)))
        for start in range(len(said) - len(wanted) + 1)
    )


def adjacent_phrase_points(phrases, question):
    """
    The bonus for writing a multi-word name as a phrase: ADJACENT_PHRASE
    per word of the longest of `phrases` that has two or more words
    (filler words such as "of" not counted) and is typed in full, side
    by side and in order, in the question. 0 when none is, or when there
    is no question.

    The scores in name_score() and DomainResolver only check that each
    word is somewhere in the question, so "invoice match" and "match the
    customer to the invoice" score the same. This bonus makes the phrase
    typed together count for more.
    """
    if not question or not ADJACENT_PHRASE:
        return 0
    longest = 0
    for phrase in phrases:
        size = len([
            w for w in re.split(r"[_\s]+", phrase.lower())
            if w and w not in NAMING_FILLER
        ])
        if size > max(longest, 1) and typed_in_full(phrase, question):
            longest = size
    return longest * ADJACENT_PHRASE


def names_column(text, column):
    """
    True if the lowercase text names the column: "home phone",
    "home_phone", or its last word ("phone"), singular or plural.

    Deliberately a word-boundary regex rather than tokenize(): it must
    accept "faxes" for "fax", which tokenize()'s simple singular rule
    turns into "faxe".
    """
    parts = column.lower().split("_")
    terms = {" ".join(parts), column.lower(), parts[-1]}
    return any(
        re.search(rf"\b{re.escape(term)}(es|s)?\b", text) for term in terms
    )


# ---------------------------------------------------------------------------
# Typo correction
# ---------------------------------------------------------------------------
# Matching above is exact, so one typo ("custmers", "suplier") means the
# word matches nothing. correct_words() maps such a word to the closest
# word in the catalog's vocabulary (table and column names, aliases,
# labels, terms, domain names), using RapidFuzz. It only ever ADDS a
# vocabulary word: the question itself is not changed, and a word that
# already matches is never touched. The vocabulary comes from the
# security-filtered catalog, so a correction can't point anywhere the
# role can't already see. Settings: typo_correction in
# config/settings/retrieval.yaml.

try:
    from rapidfuzz import fuzz, process
except ImportError:          # optional: without it, matching stays exact
    fuzz = process = None


# Common English words are never treated as typos. Fuzzy matching against
# the schema vocabulary alone "corrected" real words to longer schema words
# that contain them ("currently" -> "current", "located" -> "allocated").
# wordfreq gives each word a Zipf frequency: about 0 for a word it has
# never seen (most typos), 3 for a word seen once per million words, and
# 7 for the most common ("the").
try:
    from wordfreq import zipf_frequency
except ImportError:          # without it, every unmatched word may be corrected
    zipf_frequency = None


def fuzzy_available():
    return process is not None


def word_frequency_available():
    return zipf_frequency is not None


def is_common_word(word, min_zipf):
    """True if word is an English word at least this common (Zipf scale).
    min_zipf 0, or wordfreq not installed: always False."""
    if not min_zipf or zipf_frequency is None:
        return False
    return zipf_frequency(word, "en") >= min_zipf


def correct_words(text, known, candidates, *, min_score, min_length, margin,
                  skip=frozenset(), same_first_letter=True, common_word_zipf=0):
    """
    Corrections for the words of text that match nothing.

    known       every word form that already matches something (words
                with their tokenize() forms); such words are left alone
    candidates  the vocabulary words a typo may be corrected to
    min_score   lowest RapidFuzz ratio (0-100) accepted
    min_length  shorter words are never corrected ("po", "id", "ship")
    margin      if another candidate with a different meaning scores
                within this many points of the best, the word is
                ambiguous and left alone
    skip        words never corrected (e.g. GENERIC_TERMS)
    same_first_letter
                only correct to a word with the same first letter. Real
                typos almost never change it, while a real English word
                that isn't in the vocabulary often sits inside one that
                is ("located" -> "allocated", 88)
    common_word_zipf
                an English word at least this common (wordfreq Zipf
                frequency) is never corrected: it is a real word, not a
                typo ("currently", "located"). 0: no check

    Words containing a digit (codes such as PUR0410) are never corrected.

    Returns (corrections, ambiguous): corrections maps word ->
    (vocabulary word, score); ambiguous maps word -> the tied candidates.
    """
    corrections, ambiguous = {}, {}
    if process is None or not candidates:
        return corrections, ambiguous

    by_letter = {}
    if same_first_letter:
        for cand in candidates:
            by_letter.setdefault(cand[:1], []).append(cand)

    for word in dict.fromkeys(words(text)):   # unique, in order
        if (len(word) < min_length or word in skip
                or any(ch.isdigit() for ch in word)):
            continue
        forms = tokenize(word)
        if forms & known or forms & skip:
            continue
        if is_common_word(word, common_word_zipf):
            continue

        pool = by_letter.get(word[:1], []) if same_first_letter else candidates
        if not pool:
            continue
        found = process.extract(word, pool, scorer=fuzz.ratio,
                                score_cutoff=min_score, limit=5)
        if not found:
            continue
        best, best_score, _ = found[0]
        best_forms = tokenize(best)
        rivals = [
            cand for cand, score, _ in found[1:]
            if score >= best_score - margin and not (tokenize(cand) & best_forms)
        ]
        if rivals:
            ambiguous[word] = [best] + rivals
            continue
        corrections[word] = (best, round(best_score))

    return corrections, ambiguous
