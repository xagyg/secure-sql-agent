# Copyright (c) 2026 Brad Long
# Author: Brad Long
#
# Tests for the fan-out check (sql_diagnostics find_fan_out / FanOutError):
# SUM, COUNT or AVG over a table joined to two tables that each have many
# rows per row of it repeats every row of one for every row of the other,
# so the totals come out too big - and the query runs without an error
# (AdventureWorks Q105: product -> purchase order lines and sales order
# lines, 13.7 billion of purchases for Accessories). Such a query is sent
# to correction before it runs. No database or LLM needed.
#
#     python -m unittest tests.test_fan_out -v

import contextlib
import io
import unittest
from unittest import mock

from sqlagent import agent
from sqlagent.controls.security_context import SecurityContext
from sqlagent.execution.sql_diagnostics import fan_out_hint, find_fan_out
from tests.fixtures import make_catalog

# employees -> orders and employees -> employee_territories: both have
# many rows per employee.
FANNED = ("SELECT e.last_name, SUM(o.freight) AS freight "
          "FROM employees e "
          "JOIN orders o ON o.employee_id = e.employee_id "
          "JOIN employee_territories et ON et.employee_id = e.employee_id "
          "GROUP BY e.last_name")

TOTALLED_FIRST = (
    "WITH f AS (SELECT employee_id, SUM(freight) AS freight FROM orders GROUP BY employee_id), "
    "t AS (SELECT employee_id, COUNT(*) AS n FROM employee_territories GROUP BY employee_id) "
    "SELECT e.last_name, f.freight, t.n FROM employees e "
    "JOIN f ON f.employee_id = e.employee_id "
    "JOIN t ON t.employee_id = e.employee_id")


class Finding(unittest.TestCase):

    def setUp(self):
        self.catalog = make_catalog()

    def found(self, sql):
        return [(f["parent"], f["children"]) for f in find_fan_out(sql, self.catalog)]

    def test_two_branches_from_one_table(self):
        self.assertEqual(self.found(FANNED), [
            ("public.employees", ["public.employee_territories", "public.orders"])])

    def test_two_branches_joined_to_each_other(self):
        # No employees table: orders and employee_territories joined on
        # the employee they share.
        self.assertEqual(
            len(self.found("SELECT SUM(o.freight) FROM orders o "
                           "JOIN employee_territories et ON et.employee_id = o.employee_id")),
            1)

    def test_a_self_join_branch_counts(self):
        # Each employee's orders, repeated for each of their reports.
        self.assertEqual(len(self.found(
            "SELECT e.last_name, SUM(o.freight) FROM employees e "
            "JOIN orders o ON o.employee_id = e.employee_id "
            "JOIN employees s ON s.reports_to = e.employee_id GROUP BY 1")), 1)

    def test_left_alone(self):
        for sql in (
            # A chain down one branch: customer -> orders -> lines.
            "SELECT c.company_name, SUM(od.quantity) FROM customers c "
            "JOIN orders o ON o.customer_id = c.customer_id "
            "JOIN order_details od ON od.order_id = o.order_id GROUP BY 1",
            # Lines joined up to one row each of their parents.
            "SELECT o.order_id, SUM(od.quantity) FROM orders o "
            "JOIN order_details od ON od.order_id = o.order_id "
            "JOIN customers c ON c.customer_id = o.customer_id "
            "JOIN employees e ON e.employee_id = o.employee_id GROUP BY 1",
            # Aggregates that repeated rows don't change.
            "SELECT e.last_name, COUNT(DISTINCT o.order_id), MAX(et.territory_id) "
            "FROM employees e JOIN orders o ON o.employee_id = e.employee_id "
            "JOIN employee_territories et ON et.employee_id = e.employee_id GROUP BY 1",
            # No aggregate: a list of rows, not a total.
            "SELECT e.last_name, o.order_id, et.territory_id FROM employees e "
            "JOIN orders o ON o.employee_id = e.employee_id "
            "JOIN employee_territories et ON et.employee_id = e.employee_id",
            # Each branch totalled first - the fix the hint asks for.
            TOTALLED_FIRST,
            # Grouped by one branch: one territory row per employee in each
            # group, so the orders aren't repeated (AdventureWorks Q60,
            # revenue by vendor through productvendor).
            "SELECT et.territory_id, SUM(o.freight) FROM employees e "
            "JOIN orders o ON o.employee_id = e.employee_id "
            "JOIN employee_territories et ON et.employee_id = e.employee_id "
            "GROUP BY et.territory_id",
            "SELECT t.territory_description, SUM(o.freight) FROM employees e "
            "JOIN orders o ON o.employee_id = e.employee_id "
            "JOIN employee_territories et ON et.employee_id = e.employee_id "
            "JOIN territories t ON t.territory_id = et.territory_id GROUP BY 1",
        ):
            with self.subTest(sql=sql):
                self.assertEqual(self.found(sql), [])

    def test_hint(self):
        hint = fan_out_hint(find_fan_out(FANNED, self.catalog))
        self.assertIn("TOTALS MULTIPLIED BY THE JOINS", hint)
        self.assertIn("public.employees is joined to public.employee_territories "
                      "and public.orders", hint)
        self.assertIn("SUM(o.freight)", hint)
        self.assertIn("Total each of those tables on its own first", hint)


class InTheAgent(unittest.TestCase):

    def run_agent(self, generated, corrected):
        catalog = make_catalog()
        security = SecurityContext(user_id="sam", roles={"sales"},
                                   tables=set(catalog.tables))
        with mock.patch.object(agent, "generate_sql", return_value=generated), \
             mock.patch.object(agent, "correct_sql",
                               **({"side_effect": corrected} if isinstance(corrected, list)
                                  else {"return_value": corrected})) as correct, \
             mock.patch.object(agent, "_execute", return_value=([{"n": 1}], [])) as execute, \
             mock.patch.object(agent, "explain_results", return_value="ok"), \
             contextlib.redirect_stdout(io.StringIO()) as out:
            result = agent.run_agent("freight per employee?", catalog, [], security)
        return result, correct, execute, out.getvalue()

    def test_corrected_before_running(self):
        result, correct, execute, out = self.run_agent(FANNED, TOTALLED_FIRST)
        self.assertIn("Pre-run check: totals multiplied by the joins", out)
        self.assertIn("TOTALS MULTIPLIED BY THE JOINS", correct.call_args[0][4])
        execute.assert_called_once()
        self.assertIn("WITH", execute.call_args[0][0])
        self.assertFalse(result["blocked"])

    def test_a_correction_that_still_fans_out_gets_one_more(self):
        result, correct, execute, _ = self.run_agent(
            FANNED, [FANNED.replace("SUM(o.freight)", "SUM(o.freight * 1)"),
                     TOTALLED_FIRST])
        self.assertEqual(correct.call_count, 2)
        execute.assert_called_once()
        self.assertFalse(result["blocked"])

    def test_switched_off(self):
        with mock.patch.object(agent.get_settings().query, "check_fan_out", False):
            result, correct, execute, _ = self.run_agent(FANNED, TOTALLED_FIRST)
        correct.assert_not_called()
        execute.assert_called_once()


if __name__ == "__main__":
    unittest.main()
