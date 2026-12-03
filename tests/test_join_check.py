# Copyright (c) 2026 Brad Long
# Author: Brad Long
#
# Tests for the join check (sql_diagnostics find_mismatched_joins /
# JoinMismatchError): two key columns compared with = that hold different
# kinds of id run without an error and pair unrelated rows (AdventureWorks
# Q73: be.businessentityid = a.addressid, after a correction). They are
# sent to correction before the query runs, with the columns each side
# does match. No database or LLM needed.
#
#     python -m unittest tests.test_join_check -v

import contextlib
import io
import unittest
from unittest import mock

from sqlagent import agent
from sqlagent.controls.security_context import SecurityContext
from sqlagent.execution.sql_diagnostics import (
    find_mismatched_joins,
    join_mismatch_hint,
    same_kind_of_id,
)
from tests.fixtures import make_catalog


class Finding(unittest.TestCase):

    def setUp(self):
        self.catalog = make_catalog()

    def pairs(self, sql):
        return [(f["left"], f["right"]) for f in find_mismatched_joins(sql, self.catalog)]

    def test_different_kinds_of_id(self):
        self.assertEqual(
            self.pairs("SELECT c.company_name FROM orders o "
                       "JOIN customers c ON c.customer_id = o.employee_id"),
            [("public.customers.customer_id", "public.orders.employee_id")])

    def test_implicit_join_in_where(self):
        self.assertEqual(
            self.pairs("SELECT p.product_name FROM order_details od, products p "
                       "WHERE od.order_id = p.product_id"),
            [("public.order_details.order_id", "public.products.product_id")])

    def test_foreign_key_joins_are_fine(self):
        for sql in (
            "SELECT c.company_name FROM orders o JOIN customers c ON c.customer_id = o.customer_id",
            "SELECT e.last_name FROM employees e JOIN employees m ON e.reports_to = m.employee_id",
            # Both reference employees.employee_id: the same kind of id.
            "SELECT o.order_id FROM orders o JOIN employees e ON o.employee_id = e.reports_to",
            "SELECT p.product_name FROM order_details od JOIN products p USING (product_id)",
        ):
            with self.subTest(sql=sql):
                self.assertEqual(self.pairs(sql), [])

    def test_columns_outside_any_key_are_left_alone(self):
        self.assertEqual(
            self.pairs("SELECT c.company_name FROM customers c JOIN suppliers s ON s.city = c.city"),
            [])

    def test_with_query_columns_are_left_alone(self):
        self.assertEqual(
            self.pairs("WITH t AS (SELECT employee_id AS customer_id FROM orders) "
                       "SELECT c.company_name FROM customers c JOIN t ON t.customer_id = c.customer_id"),
            [])

    def test_correlated_subquery(self):
        self.assertEqual(
            self.pairs("SELECT c.company_name FROM customers c WHERE EXISTS "
                       "(SELECT 1 FROM orders o WHERE o.order_id = c.customer_id)"),
            [("public.orders.order_id", "public.customers.customer_id")])

    def test_unparseable(self):
        self.assertEqual(self.pairs("SELECT FROM WHERE"), [])

    def test_hint_names_the_column_to_use_instead(self):
        # AdventureWorks Q4 / Q75: customer.customerid = bea.businessentityid
        # needed "use customer.personid or customer.storeid".
        hint = join_mismatch_hint(find_mismatched_joins(
            "SELECT c.company_name FROM orders o JOIN customers c ON c.customer_id = o.employee_id",
            self.catalog))
        self.assertIn("Use public.orders.customer_id instead of public.orders.employee_id", hint)

    def test_hint_names_the_matching_columns(self):
        hint = join_mismatch_hint(find_mismatched_joins(
            "SELECT c.company_name FROM orders o JOIN customers c ON c.customer_id = o.employee_id",
            self.catalog))
        self.assertIn("JOIN ON UNRELATED COLUMNS", hint)
        self.assertIn("public.customers.customer_id matches: ", hint)
        self.assertIn("public.orders.customer_id", hint)
        self.assertIn("public.orders.employee_id matches: ", hint)
        self.assertIn("public.employees.employee_id", hint)


BAD = ("SELECT c.company_name, COUNT(*) FROM orders o "
       "JOIN customers c ON c.customer_id = o.employee_id GROUP BY c.company_name")
GOOD = ("SELECT c.company_name, COUNT(*) FROM orders o "
        "JOIN customers c ON c.customer_id = o.customer_id GROUP BY c.company_name")


class SameKindOfId(unittest.TestCase):
    """The hint's "matches" and "Use X instead" only name columns of the
    same kind of id - not every column that ends at the same table
    (AdventureWorks Q114: vendorid is not a salespersonid)."""

    # The AdventureWorks shape: businessentity issues one id that person,
    # vendor and store share; employee and salesperson are people.
    REFERENCES = {}
    for a, b in (
        ("person.businessentityid", "businessentity.businessentityid"),
        ("vendor.businessentityid", "businessentity.businessentityid"),
        ("store.businessentityid", "businessentity.businessentityid"),
        ("businessentityaddress.businessentityid", "businessentity.businessentityid"),
        ("employee.businessentityid", "person.businessentityid"),
        ("salesperson.businessentityid", "employee.businessentityid"),
        ("customer.personid", "person.businessentityid"),
        ("customer.storeid", "store.businessentityid"),
        ("purchaseorderheader.vendorid", "vendor.businessentityid"),
        ("salesorderheader.salespersonid", "salesperson.businessentityid"),
        ("emailaddress.businessentityid", "person.businessentityid"),
    ):
        REFERENCES.setdefault(tuple(a.split(".")), set()).add(tuple(b.split(".")))

    def same(self, a, b):
        return same_kind_of_id(tuple(a.split(".")), tuple(b.split(".")), self.REFERENCES)

    def test_related(self):
        for a, b in (
            ("customer.personid", "businessentityaddress.businessentityid"),
            ("customer.storeid", "businessentityaddress.businessentityid"),
            ("purchaseorderheader.vendorid", "vendor.businessentityid"),
            ("purchaseorderheader.vendorid", "businessentityaddress.businessentityid"),
            ("salesorderheader.salespersonid", "person.businessentityid"),
            ("emailaddress.businessentityid", "employee.businessentityid"),
        ):
            with self.subTest(a=a, b=b):
                self.assertTrue(self.same(a, b))
                self.assertTrue(self.same(b, a))

    def test_only_a_distant_ancestor_in_common(self):
        for a, b in (
            ("purchaseorderheader.vendorid", "salesorderheader.salespersonid"),
            ("purchaseorderheader.vendorid", "person.businessentityid"),
            ("customer.storeid", "customer.personid"),
            ("vendor.businessentityid", "store.businessentityid"),
        ):
            with self.subTest(a=a, b=b):
                self.assertFalse(self.same(a, b))
                self.assertFalse(self.same(b, a))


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
            result = agent.run_agent("orders per customer?", catalog, [], security)
        return result, correct, execute, out.getvalue()

    def test_corrected_before_running(self):
        result, correct, execute, out = self.run_agent(BAD, GOOD)
        self.assertIn("Pre-run check: join on unrelated columns", out)
        self.assertIn("JOIN ON UNRELATED COLUMNS", correct.call_args[0][4])
        execute.assert_called_once()
        self.assertIn("o.customer_id", execute.call_args[0][0])
        self.assertFalse(result["blocked"])

    def test_a_correction_that_joins_unrelated_columns_is_not_run(self):
        # The Q73 shape: the correction itself introduces the bad join -
        # and keeps sending it back.
        result, correct, execute, out = self.run_agent(
            "SELECT c.company_name FROM orders o JOIN customers c ON c.custid = o.customer_id",
            BAD)
        execute.assert_not_called()
        self.assertEqual(result["reason"], "error")

    def test_a_bad_join_in_a_correction_gets_one_more_correction(self):
        # AdventureWorks Q75: the first correction fixed the missing column
        # with an unrelated join; the second, with the join hint, ran.
        result, correct, execute, out = self.run_agent(
            "SELECT c.company_name FROM orders o JOIN customers c ON c.custid = o.customer_id",
            [BAD, GOOD])
        self.assertIn("JOIN ON UNRELATED COLUMNS", correct.call_args_list[1][0][4])
        execute.assert_called_once()
        self.assertIn("o.customer_id", execute.call_args[0][0])
        self.assertFalse(result["blocked"])

    def test_switched_off(self):
        with mock.patch.object(agent.get_settings().query, "check_joins", False):
            result, correct, execute, _ = self.run_agent(BAD, GOOD)
        correct.assert_not_called()
        execute.assert_called_once()


if __name__ == "__main__":
    unittest.main()
