# Copyright (c) 2026 Brad Long
# Author: Brad Long
#
# Tests for the unqualified-subquery-column check (sql_diagnostics
# find_ambiguous_subquery_columns / AmbiguousColumnError): in
#
#     ... WHERE NOT EXISTS (SELECT 1 FROM orders o WHERE o.customer_id = customer_id)
#
# the bare customer_id is orders.customer_id, not the outer table's, so
# the subquery compares orders with itself and the query silently returns
# the wrong rows (Odoo batch Q90, twice). It is sent to correction before
# it runs. No database or LLM needed.
#
#     python -m unittest tests.test_subquery_columns -v

import contextlib
import io
import unittest
from unittest import mock

from sqlagent import agent
from sqlagent.controls.security_context import SecurityContext
from sqlagent.execution.sql_diagnostics import (
    ambiguous_column_hint,
    find_ambiguous_subquery_columns,
)
from tests.fixtures import make_catalog


class Finding(unittest.TestCase):

    def setUp(self):
        self.catalog = make_catalog()

    def find(self, sql):
        return find_ambiguous_subquery_columns(sql, self.catalog)

    def test_self_comparison_in_a_correlated_subquery(self):
        # The Q90 shape: the outer table has no alias.
        self.assertEqual(
            self.find("SELECT * FROM customers WHERE NOT EXISTS "
                      "(SELECT 1 FROM orders o WHERE o.customer_id = customer_id)"),
            [("customer_id", "o", "customers")])

    def test_inner_table_without_an_alias(self):
        self.assertEqual(
            self.find("SELECT company_name FROM customers WHERE EXISTS "
                      "(SELECT 1 FROM orders WHERE orders.customer_id = customer_id)"),
            [("customer_id", "orders", "customers")])

    def test_qualified_correlation_is_fine(self):
        self.assertEqual(
            self.find("SELECT company_name FROM customers c WHERE NOT EXISTS "
                      "(SELECT 1 FROM orders o WHERE o.customer_id = c.customer_id)"),
            [])

    def test_uncorrelated_in_subquery_is_fine(self):
        # customer_id in the subquery's SELECT list means orders.customer_id,
        # as intended.
        self.assertEqual(
            self.find("SELECT company_name FROM customers "
                      "WHERE customer_id IN (SELECT customer_id FROM orders)"),
            [])

    def test_column_only_the_outer_table_has_is_fine(self):
        # country isn't on orders, so it binds outward, as meant.
        self.assertEqual(
            self.find("SELECT company_name FROM customers c WHERE EXISTS "
                      "(SELECT 1 FROM orders o WHERE o.customer_id = c.customer_id "
                      "AND country = 'Germany')"),
            [])

    def test_filter_on_the_inner_table_is_fine(self):
        # Compared with a literal, not with an inner column.
        self.assertEqual(
            self.find("SELECT company_name FROM customers c WHERE EXISTS "
                      "(SELECT 1 FROM suppliers s WHERE s.city = c.city "
                      "AND country = 'Germany')"),
            [])

    def test_top_level_query_is_not_checked(self):
        self.assertEqual(
            self.find("SELECT o.order_id FROM orders o JOIN customers c "
                      "ON o.customer_id = customer_id"),
            [])

    def test_unparseable_sql(self):
        self.assertEqual(self.find("SELECT FROM WHERE"), [])

    def test_hint(self):
        hint = ambiguous_column_hint([("customer_id", "o", "customers")])
        self.assertIn("UNQUALIFIED COLUMN IN A SUBQUERY", hint)
        self.assertIn("means o.customer_id, not customers.customer_id", hint)
        self.assertIn("qualify", hint)


class InTheAgent(unittest.TestCase):

    def run_agent(self, generated, corrected):
        catalog = make_catalog()
        security = SecurityContext(user_id="sam", roles={"sales"},
                                   tables=set(catalog.tables))
        with mock.patch.object(agent, "generate_sql", return_value=generated), \
             mock.patch.object(agent, "correct_sql", return_value=corrected) as correct, \
             mock.patch.object(agent, "_execute", return_value=([{"n": 1}], [])) as execute, \
             mock.patch.object(agent, "explain_results", return_value="ok"), \
             contextlib.redirect_stdout(io.StringIO()) as out:
            agent.run_agent("customers with no orders?", catalog, [], security)
        return correct, execute, out.getvalue()

    def test_corrected_before_running(self):
        correct, execute, out = self.run_agent(
            "SELECT company_name FROM customers WHERE NOT EXISTS "
            "(SELECT 1 FROM orders o WHERE o.customer_id = customer_id)",
            "SELECT c.company_name FROM customers c WHERE NOT EXISTS "
            "(SELECT 1 FROM orders o WHERE o.customer_id = c.customer_id)")
        self.assertIn("Pre-run check: unqualified column in a subquery", out)
        self.assertIn("Not run: correcting it first", out)
        self.assertIn("UNQUALIFIED COLUMN IN A SUBQUERY", correct.call_args[0][4])
        # Only the corrected SQL ran.
        execute.assert_called_once()
        self.assertIn("c.customer_id", execute.call_args[0][0])

    def test_same_mistake_in_the_correction_is_not_run(self):
        correct, execute, out = self.run_agent(
            "SELECT company_name FROM customers WHERE NOT EXISTS "
            "(SELECT 1 FROM orders o WHERE o.customer_id = customer_id)",
            "SELECT company_name FROM customers WHERE NOT EXISTS "
            "(SELECT 1 FROM orders AS o WHERE o.customer_id = customer_id) "
            "ORDER BY company_name")
        execute.assert_not_called()
        # Corrected once more (a pre-run check failed), then the model sent
        # the same SQL back.
        self.assertEqual(correct.call_count, 2)
        self.assertIn("Correction produced the same SQL", out)


if __name__ == "__main__":
    unittest.main()
