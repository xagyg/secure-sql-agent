# Copyright (c) 2026 Brad Long
# Author: Brad Long
#
# Tests for two checks the code makes instead of trusting the model:
#   - a subquery in FROM / JOIN or a WITH query: checked and run as is
#   - a reference the query doesn't define: one rewrite, not a security block
#   - a question about something the database doesn't record
#     (semantic model not_recorded): "not available" before any SQL
# No database or LLM needed.
#
#     python -m unittest tests.test_deterministic_checks -v

import contextlib
import dataclasses
import io
import unittest
from unittest import mock

from sqlagent import agent
from sqlagent.adaptive.text_match import tokenize
from sqlagent.controls.security_context import SecurityContext
from tests.fixtures import make_catalog

# The shapes of the failing Odoo queries, on Northwind tables.
FINE = (
    "SELECT c.company_name FROM customers c WHERE "
    "EXISTS (SELECT 1 FROM orders o WHERE o.customer_id = c.customer_id)")
DERIVED = (                    # Q19
    "SELECT c.company_name, cy.total FROM customers c "
    "JOIN (SELECT customer_id, SUM(freight) AS total FROM orders GROUP BY customer_id) cy "
    "ON cy.customer_id = c.customer_id")
REWRITTEN = ("SELECT c.company_name, SUM(o.freight) AS total FROM customers c "
             "JOIN orders o ON o.customer_id = c.customer_id GROUP BY c.company_name")
# AdventureWorks Q97: p is used but never joined.
UNDEFINED_ALIAS = ("SELECT p.first_name, COUNT(*) FROM employees e "
                   "JOIN orders o ON o.employee_id = e.employee_id GROUP BY p.first_name")
DEFINED = ("SELECT e.first_name, COUNT(*) FROM employees e "
           "JOIN orders o ON o.employee_id = e.employee_id GROUP BY e.first_name")


def run(generated, corrections=(), question="customers?"):
    catalog = make_catalog()
    security = SecurityContext(user_id="sam", roles={"sales"},
                               tables=set(catalog.tables))
    with mock.patch.object(agent, "generate_sql", return_value=generated) as generate, \
         mock.patch.object(agent, "correct_sql", side_effect=list(corrections)) as correct, \
         mock.patch.object(agent, "_execute", return_value=([{"n": 1}], [])) as execute, \
         mock.patch.object(agent, "explain_results", return_value="ok"), \
         contextlib.redirect_stdout(io.StringIO()) as out:
        result = agent.run_agent(question, catalog, [], security)
    return result, generate, correct, execute, out.getvalue()


class SubqueryInFrom(unittest.TestCase):

    def test_derived_table_runs_as_written(self):
        result, _, correct, execute, _ = run(DERIVED)
        correct.assert_not_called()
        execute.assert_called_once()
        self.assertIn("JOIN (SELECT", execute.call_args[0][0])
        self.assertFalse(result["blocked"])

    def test_with_query_runs_as_written(self):
        result, _, correct, execute, _ = run(
            "WITH t AS (SELECT customer_id, SUM(freight) AS total FROM orders "
            "GROUP BY customer_id) SELECT c.company_name, t.total FROM customers c "
            "JOIN t ON t.customer_id = c.customer_id")
        correct.assert_not_called()
        execute.assert_called_once()
        self.assertFalse(result["blocked"])


class UndefinedReference(unittest.TestCase):

    def test_rewritten_once_not_blocked(self):
        result, _, correct, execute, out = run(UNDEFINED_ALIAS, [DEFINED])
        self.assertIn("QUERY REFERENCE NOT DEFINED", correct.call_args[0][4])
        self.assertIn("'p' is not a table or alias", correct.call_args[0][4])
        self.assertIn("fix the query's references", out)
        self.assertNotIn("[security]", out)
        execute.assert_called_once()
        self.assertFalse(result["blocked"])

    def test_second_failure_is_an_error_not_a_block(self):
        result, _, correct, execute, _ = run(UNDEFINED_ALIAS,
                                             [UNDEFINED_ALIAS + " ORDER BY 2"])
        self.assertEqual(correct.call_count, 1)
        execute.assert_not_called()
        self.assertFalse(result["blocked"])
        self.assertEqual(result["reason"], "error")


class NotRecorded(unittest.TestCase):

    def setUp(self):
        self.catalog = make_catalog()
        # A copy: the semantic model may be shared with other tests.
        self.catalog.semantic = dataclasses.replace(self.catalog.semantic, not_recorded={
            "timesheets": (("timesheets", "billable hours", "exceeded allocated hours"),
                           "no timesheet app")})

    def match(self, question):
        return self.catalog.semantic.not_recorded_match(tokenize(question))

    def test_matches(self):
        self.assertEqual(self.match("Show me projects with no timesheets recorded")[0], "timesheets")
        self.assertEqual(self.match("Which employees have the most billable hours?")[0], "timesheets")
        self.assertEqual(self.match("Which projects have exceeded their allocated hours?")[0],
                         "timesheets")

    def test_other_questions_dont_match(self):
        self.assertIsNone(self.match("Show allocated hours per project"))
        self.assertIsNone(self.match("Which employees work in sales?"))

    def test_answered_before_any_sql(self):
        catalog = self.catalog
        security = SecurityContext(user_id="sam", roles={"sales"},
                                   tables=set(catalog.tables))
        with mock.patch.object(agent, "generate_sql") as generate, \
             contextlib.redirect_stdout(io.StringIO()) as out:
            result = agent.run_agent("Which employees have the most billable hours?",
                                     catalog, [], security)
        generate.assert_not_called()
        self.assertEqual(result["rule"], "not_available")
        self.assertIn("Not recorded in this database: timesheets", out.getvalue())

    def test_odoo_model_lists_timesheets(self):
        from sqlagent.adaptive.semantic_model import load_semantic_model
        from pathlib import Path
        root = Path(__file__).resolve().parent.parent
        with contextlib.redirect_stdout(io.StringIO()):
            model = load_semantic_model(root / "config/databases/odoo/semantic")
        self.assertIn("timesheets", model.not_recorded)
        self.assertEqual(model.not_recorded_match(tokenize("hours worked by Mitchell"))[0],
                         "timesheets")

    def test_adventureworks_model_lists_country_of_manufacture(self):
        from sqlagent.adaptive.semantic_model import load_semantic_model
        from pathlib import Path
        root = Path(__file__).resolve().parent.parent
        with contextlib.redirect_stdout(io.StringIO()):
            model = load_semantic_model(root / "config/databases/adventureworks/semantic")
        match = model.not_recorded_match(tokenize(
            "Which customers have purchased products manufactured in a "
            "different country from their own?"))
        self.assertEqual(match[0], "country_of_manufacture")
        # Questions about making things, or about countries, still run.
        for question in ("Which products were manufactured last month?",
                         "Which products are made in-house?",
                         "How many products manufactured in-house were sold in each country?"):
            self.assertIsNone(model.not_recorded_match(tokenize(question)), question)


if __name__ == "__main__":
    unittest.main()
