# Copyright (c) 2026 Brad Long
# Author: Brad Long
#
# Tests for the adjacent-phrase bonus (table_match.adjacent_phrase in
# config/settings/retrieval.yaml): a name of two or more words typed side
# by side and in order ("invoice match") scores more than the same words
# spread through the question ("match the customer to the invoice"), in
# table search (SchemaCatalog.name_score) and in domain routing
# (DomainResolver: table scores and domain aliases). No database needed.
#
#     python -m unittest tests.test_adjacent_phrase -v

import unittest
from unittest import mock

from pydantic import ValidationError

from sqlagent.adaptive import text_match
from sqlagent.adaptive.domains import DomainResolver
from sqlagent.adaptive.text_match import (
    ADJACENT_PHRASE,
    FULL_NAME_MATCH,
    PARTIAL_NAME_MATCH,
    adjacent_phrase_points,
)
from sqlagent.settings import TableMatch
from tests.fixtures import make_catalog


TOGETHER = "show the invoice match status"
APART = "match each customer to an invoice"
REVERSED = "show the match invoice status"

EXTRA = {
    "public.invoice_match": ["invoice_match_id", "status"],
    "public.invoice": ["invoice_id", "amount"],
    "public.match_rule": ["match_rule_id", "rule_text"],
}


def domain(label, tables, aliases=None):
    return {"label": label, "aliases": set(aliases or {label.lower()}),
            "tables": set(tables), "roles": {}, "where": set(), "hops": 1,
            "fallback_tables": ()}


class AdjacentPhrasePoints(unittest.TestCase):

    def test_two_words_typed_together(self):
        self.assertEqual(
            adjacent_phrase_points(["invoice_match"], TOGETHER),
            2 * ADJACENT_PHRASE)

    def test_words_apart_or_reversed_score_nothing(self):
        self.assertEqual(adjacent_phrase_points(["invoice_match"], APART), 0)
        self.assertEqual(adjacent_phrase_points(["invoice_match"], REVERSED), 0)

    def test_single_word_phrase_scores_nothing(self):
        self.assertEqual(adjacent_phrase_points(["invoice"], TOGETHER), 0)

    def test_plurals_and_case_count_as_together(self):
        self.assertEqual(
            adjacent_phrase_points(["sales order"], "List Sales Orders"),
            2 * ADJACENT_PHRASE)

    def test_longest_phrase_counts_once(self):
        self.assertEqual(
            adjacent_phrase_points(
                ["purchase order", "purchase order line"],
                "show each purchase order line"),
            3 * ADJACENT_PHRASE)

    def test_filler_words_not_counted(self):
        # "bill of materials" is two words long, not three.
        self.assertEqual(
            adjacent_phrase_points(["bill of materials"],
                                   "show the bill of materials"),
            2 * ADJACENT_PHRASE)

    def test_no_question_scores_nothing(self):
        self.assertEqual(adjacent_phrase_points(["invoice_match"], None), 0)
        self.assertEqual(adjacent_phrase_points(["invoice_match"], ""), 0)

    def test_zero_setting_turns_it_off(self):
        with mock.patch.object(text_match, "ADJACENT_PHRASE", 0):
            self.assertEqual(
                text_match.adjacent_phrase_points(["invoice_match"], TOGETHER), 0)


class TableScores(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.catalog = make_catalog(extra_tables=EXTRA)
        cls.table = cls.catalog.tables["public.invoice_match"]

    def score(self, question, table="public.invoice_match", with_question=True):
        terms = self.catalog.question_terms(question)
        return self.catalog.name_score(
            self.catalog.tables[table], terms,
            question if with_question else None)

    def test_together_beats_apart(self):
        full = 2 * FULL_NAME_MATCH
        self.assertEqual(self.score(APART), full)
        self.assertEqual(self.score(REVERSED), full)
        self.assertEqual(self.score(TOGETHER), full + 2 * ADJACENT_PHRASE)

    def test_without_question_unchanged(self):
        # Callers that only test the FULL_NAME_MATCH line pass no question.
        self.assertEqual(self.score(TOGETHER, with_question=False),
                         2 * FULL_NAME_MATCH)

    def test_partial_match_gets_no_bonus(self):
        # "match rule" isn't typed; only "match" of match_rule matched.
        self.assertEqual(self.score(TOGETHER, "public.match_rule"),
                         PARTIAL_NAME_MATCH)

    def test_search_ranks_the_phrase_first(self):
        ranked = self.catalog.search(TOGETHER, limit=3)
        self.assertEqual(ranked[0][1]["name"], "invoice_match")
        scores = {t["name"]: s for s, t in ranked}
        self.assertGreater(scores["invoice_match"] - scores["invoice"],
                           2 * FULL_NAME_MATCH - FULL_NAME_MATCH)

    def test_alias_typed_together(self):
        table = dict(self.catalog.tables["public.invoice"],
                     aliases=["vendor bill"])
        terms_apart = self.catalog.question_terms("bill from each vendor")
        terms_together = self.catalog.question_terms("show each vendor bill")
        apart = self.catalog.name_score(table, terms_apart, "bill from each vendor")
        together = self.catalog.name_score(table, terms_together,
                                           "show each vendor bill")
        self.assertEqual(together - apart, 2 * ADJACENT_PHRASE)


class DomainRouting(unittest.TestCase):

    def resolver(self, domains):
        catalog = make_catalog(extra_tables=EXTRA)
        return DomainResolver(catalog, domains=domains, role_aliases={},
                              function_aliases={})

    def test_table_phrase_widens_the_gap(self):
        r = self.resolver({
            "recon": domain("Reconciliation", ["invoice_match"]),
            "billing": domain("Billing", ["invoice", "match_rule"]),
        })

        def what(question):
            return {s.key: s.what for s in r.resolve(question).scores}

        together, apart = what(TOGETHER), what(APART)
        self.assertEqual(together["recon"], 1.0)
        self.assertEqual(apart["recon"], 1.0)
        self.assertLess(together["billing"], apart["billing"])

    def test_domain_alias_typed_together_breaks_a_tie(self):
        # "payable" names both; only Payables has "accounts payable".
        domains = {
            "payables": domain("Payables", ["suppliers"],
                               aliases={"accounts payable"}),
            "cash": domain("Cash", ["orders"], aliases={"payable", "accounts"}),
        }
        r = self.resolver(domains)
        d = r.resolve("in accounts payable, what is outstanding?")
        self.assertEqual(d.domains, ["payables"])

        # The same words apart: no bonus, the two domains tie.
        d = r.resolve("which accounts are payable?")
        self.assertEqual(d.mode, "blended")


class Setting(unittest.TestCase):

    def test_default(self):
        self.assertEqual(TableMatch().adjacent_phrase, 10)

    def test_negative_rejected(self):
        with self.assertRaises(ValidationError):
            TableMatch(adjacent_phrase=-1)


if __name__ == "__main__":
    unittest.main()
