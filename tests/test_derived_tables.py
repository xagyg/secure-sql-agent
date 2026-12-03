# Copyright (c) 2026 Brad Long
# Author: Brad Long
#
# Derived tables (subqueries in FROM / JOIN) and WITH queries (CTEs) in
# sql_policy.prepare_sql(): checked scope by scope instead of rejected.
# A column of a derived table or WITH query must be one it outputs; its
# own columns are checked where it reads them from a real table. The
# "Blocked" cases are the ways a restricted column or table could be
# laundered through one. No database or LLM needed.
#
#     python -m unittest tests.test_derived_tables -v

import unittest

import sqlglot
from sqlglot import exp

from sqlagent.controls import sql_policy
from sqlagent.controls.row_scope import apply_row_scope
from sqlagent.controls.security_context import SecurityContext
from sqlagent.controls.sql_policy import prepare_sql
from tests.fixtures import make_catalog


class _Base(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        # territories is a real table this role can't see.
        cls.catalog = make_catalog(exclude={"territories"})
        cls.catalog.database_table_names |= {"territories"}
        cls.security = SecurityContext(
            user_id="test", roles={"demo"}, tables=set(cls.catalog.tables),
            denied_columns={"public.customers": {"phone", "fax", "address"}},
        )

    def prepare(self, sql):
        return prepare_sql(sql, self.security, self.catalog)

    def ok(self, sql):
        p = self.prepare(sql)
        self.assertIsNone(p.failure_reason, f"{sql}\n-> {p.failure_reason}")
        sqlglot.parse_one(p.sql, read="postgres")
        return p

    def blocked(self, sql, code):
        p = self.prepare(sql)
        self.assertIsNotNone(p.failure_reason, f"ran: {p.sql}")
        self.assertEqual(p.failure_reason.code, code, str(p.failure_reason))
        return p


class Allowed(_Base):

    def test_derived_table_aggregate(self):
        p = self.ok("SELECT c.company_name, t.total FROM customers c JOIN "
                    "(SELECT customer_id, SUM(freight) AS total FROM orders "
                    "GROUP BY customer_id) t ON t.customer_id = c.customer_id")
        self.assertIn("LIMIT", p.sql)

    def test_with_query(self):
        self.ok("WITH t AS (SELECT customer_id, SUM(freight) AS total FROM orders "
                "GROUP BY customer_id) SELECT c.company_name, t.total FROM customers c "
                "JOIN t ON t.customer_id = c.customer_id")

    def test_aliased_with_query_and_a_later_one_reading_an_earlier_one(self):
        self.ok("WITH a AS (SELECT customer_id, COUNT(*) AS n FROM orders GROUP BY customer_id), "
                "b AS (SELECT x.customer_id, x.n FROM a AS x WHERE x.n > 5) "
                "SELECT c.company_name, b.n FROM b JOIN customers c ON c.customer_id = b.customer_id")

    def test_pre_aggregated_sides_then_joined(self):
        # The fix for totals inflated by joining two detail tables.
        self.ok("WITH sold AS (SELECT product_id, SUM(quantity) AS qty FROM order_details "
                "GROUP BY product_id), stock AS (SELECT product_id, units_in_stock FROM products) "
                "SELECT p.product_name, sold.qty, stock.units_in_stock FROM products p "
                "JOIN sold ON sold.product_id = p.product_id "
                "JOIN stock ON stock.product_id = p.product_id")

    def test_top_n_per_group(self):
        self.ok("WITH ranked AS (SELECT o.ship_country, o.customer_id, SUM(o.freight) AS f, "
                "ROW_NUMBER() OVER (PARTITION BY o.ship_country ORDER BY SUM(o.freight) DESC) AS rn "
                "FROM orders o GROUP BY o.ship_country, o.customer_id) "
                "SELECT ship_country, customer_id, f FROM ranked WHERE rn <= 5")

    def test_recursive_with_query(self):
        self.ok("WITH RECURSIVE chain AS (SELECT employee_id, reports_to, 1 AS depth "
                "FROM employees WHERE reports_to IS NULL UNION ALL "
                "SELECT e.employee_id, e.reports_to, chain.depth + 1 FROM employees e "
                "JOIN chain ON e.reports_to = chain.employee_id) "
                "SELECT employee_id, depth FROM chain")

    def test_year_over_year_shape(self):
        # AdventureWorks Q102: yearly totals in a derived table, joined to itself.
        self.ok("SELECT cur.customer_id FROM "
                "(SELECT customer_id, EXTRACT(YEAR FROM order_date) AS y, SUM(freight) AS s "
                " FROM orders GROUP BY 1, 2) cur JOIN "
                "(SELECT customer_id, EXTRACT(YEAR FROM order_date) AS y, SUM(freight) AS s "
                " FROM orders GROUP BY 1, 2) prev "
                "ON prev.customer_id = cur.customer_id AND prev.y = cur.y - 1 WHERE cur.s > prev.s")

    def test_star_through_a_with_query(self):
        p = self.ok("WITH x AS (SELECT * FROM customers) SELECT * FROM x")
        self.assertIn("x.company_name", p.sql)
        for restricted in ("fax", "address", "phone"):
            self.assertNotIn(restricted, p.sql)

    def test_alias_star_of_a_derived_table(self):
        p = self.ok("SELECT d.*, c.city FROM customers c JOIN "
                    "(SELECT customer_id, COUNT(*) AS n FROM orders GROUP BY customer_id) d "
                    "ON d.customer_id = c.customer_id")
        self.assertTrue(p.sql.startswith("SELECT d.customer_id, d.n, c.city"))

    def test_column_list_on_the_alias(self):
        self.ok("SELECT t.cid, t.total FROM (SELECT customer_id, SUM(freight) "
                "FROM orders GROUP BY customer_id) AS t(cid, total)")

    def test_with_query_named_like_a_hidden_table(self):
        # The role can't see territories. The name refers to the WITH query,
        # which reads only region, so it runs - and the answer doesn't
        # reveal whether a hidden table of that name exists.
        self.ok("WITH territories AS (SELECT region_id FROM region) "
                "SELECT region_id FROM territories")

    def test_correlated_subquery_against_a_derived_table(self):
        self.ok("SELECT d.customer_id FROM (SELECT customer_id, SUM(freight) AS s "
                "FROM orders GROUP BY customer_id) d WHERE EXISTS "
                "(SELECT 1 FROM customers c WHERE c.customer_id = d.customer_id)")

    def test_restricted_column_still_stripped_from_the_outer_list(self):
        p = self.ok("WITH n AS (SELECT customer_id, COUNT(*) AS k FROM orders GROUP BY customer_id) "
                    "SELECT c.company_name, c.fax, n.k FROM customers c "
                    "JOIN n ON n.customer_id = c.customer_id")
        self.assertEqual(p.withheld, ["fax"])


class Blocked(_Base):

    def test_restricted_column_renamed_in_a_derived_table(self):
        self.blocked("SELECT t.f FROM (SELECT fax AS f FROM customers) t",
                     sql_policy.COLUMN_NOT_AUTHORISED)

    def test_restricted_column_renamed_by_a_column_list(self):
        self.blocked("SELECT t.a FROM (SELECT c.fax FROM customers c) AS t(a)",
                     sql_policy.COLUMN_NOT_AUTHORISED)

    def test_restricted_column_inside_a_with_query(self):
        self.blocked("WITH x AS (SELECT c.fax FROM customers c) SELECT * FROM x",
                     sql_policy.COLUMN_NOT_AUTHORISED)
        self.blocked("WITH x AS (SELECT fax FROM customers) SELECT 1 FROM x",
                     sql_policy.COLUMN_NOT_AUTHORISED)

    def test_restricted_column_in_a_with_query_filter_or_join(self):
        self.blocked("WITH x AS (SELECT customer_id FROM customers WHERE fax LIKE '0%') "
                     "SELECT * FROM x", sql_policy.COLUMN_NOT_AUTHORISED)
        self.blocked("WITH x AS (SELECT customer_id, city FROM customers) SELECT x.city "
                     "FROM x JOIN customers c ON c.fax = x.city",
                     sql_policy.COLUMN_NOT_AUTHORISED)

    def test_restricted_column_through_an_expanded_star(self):
        # The inner * expands without fax, so the outer t.fax resolves to
        # nothing: not run.
        self.blocked("SELECT t.fax FROM (SELECT * FROM customers) t",
                     sql_policy.UNRESOLVED)
        self.blocked("WITH x AS (SELECT * FROM customers) SELECT x.phone FROM x",
                     sql_policy.UNRESOLVED)

    def test_hidden_table_inside_a_with_query_or_derived_table(self):
        for sql in (
            "WITH x AS (SELECT * FROM territories) SELECT * FROM x",
            "SELECT * FROM (SELECT * FROM (SELECT territory_id FROM territories) a) b",
            "SELECT r.region_id FROM region r JOIN (SELECT region_id FROM territories) t "
            "ON t.region_id = r.region_id",
        ):
            with self.subTest(sql=sql):
                self.blocked(sql, sql_policy.TABLE_NOT_AUTHORISED)

    def test_with_query_reading_the_real_table_of_its_own_name(self):
        # Not RECURSIVE: inside its own body the name is the real table.
        self.blocked("WITH territories AS (SELECT * FROM territories) "
                     "SELECT * FROM territories", sql_policy.TABLE_NOT_AUTHORISED)

    def test_forward_reference_is_the_real_table(self):
        self.blocked("WITH a AS (SELECT * FROM territories), territories AS "
                     "(SELECT 1 AS x) SELECT * FROM a", sql_policy.TABLE_NOT_AUTHORISED)

    def test_with_query_is_not_visible_outside_its_subquery(self):
        self.blocked("SELECT s.x FROM (WITH territories AS (SELECT 1 AS x) "
                     "SELECT x FROM territories) s, territories",
                     sql_policy.TABLE_NOT_AUTHORISED)

    def test_table_alias_shadows_a_with_query_of_the_same_name(self):
        # FROM customers x: x.fax is customers.fax, whatever WITH x outputs.
        self.blocked("WITH x AS (SELECT city AS fax FROM customers) "
                     "SELECT x.fax FROM customers x WHERE x.fax = '1'",
                     sql_policy.COLUMN_NOT_AUTHORISED)
        self.blocked("WITH x AS (SELECT city AS fax FROM customers) "
                     "SELECT x.city FROM customers x WHERE x.fax = '1'",
                     sql_policy.COLUMN_NOT_AUTHORISED)

    def test_with_query_named_like_a_visible_table(self):
        self.blocked("WITH customers AS (SELECT 1 AS a) SELECT a FROM customers",
                     sql_policy.UNRESOLVED)

    def test_whole_row_of_a_derived_table(self):
        for sql in ("SELECT row_to_json(t) FROM (SELECT company_name FROM customers) t",
                    "SELECT t FROM (SELECT company_name FROM customers) t",
                    "WITH x AS (SELECT company_name FROM customers) SELECT to_jsonb(x.*) FROM x"):
            with self.subTest(sql=sql):
                p = self.prepare(sql)
                self.assertIn("Whole-row", p.failure_reason)

    def test_data_modifying_with_query(self):
        self.blocked("WITH d AS (DELETE FROM orders RETURNING order_id) SELECT * FROM d",
                     sql_policy.READ_ONLY)

    def test_undefined_alias_is_unresolved_not_a_policy_block(self):
        # AdventureWorks Q97.
        self.blocked("SELECT p.first_name FROM employees e", sql_policy.UNRESOLVED)

    def test_column_a_derived_table_does_not_output(self):
        p = self.blocked("SELECT t.freight FROM (SELECT customer_id FROM orders) t",
                         sql_policy.UNRESOLVED)
        self.assertIn("'t' has no column 'freight'", p.failure_reason)

    def test_same_alias_twice_in_one_from(self):
        # AdventureWorks Q97's correction: sp for salesperson and stateprovince.
        p = self.blocked("SELECT o.order_id FROM orders o JOIN employees e "
                         "ON e.employee_id = o.employee_id JOIN customers e "
                         "ON e.customer_id = o.customer_id", sql_policy.UNRESOLVED)
        self.assertIn("'e' is used for two tables", p.failure_reason)
        # The same alias in different subqueries is fine.
        self.ok("SELECT o.order_id FROM orders o WHERE EXISTS "
                "(SELECT 1 FROM orders o WHERE o.freight > 10)")

    def test_alias_used_in_an_on_before_its_join(self):
        # Odoo Q35's correction: ON sm.purchase_line_id = pol.id, with
        # JOIN purchase_order_line pol on the next line.
        p = self.blocked("SELECT o.order_id FROM orders o "
                         "JOIN order_details od ON od.product_id = p.product_id "
                         "JOIN products p ON p.product_id = od.product_id",
                         sql_policy.UNRESOLVED)
        self.assertIn("'p' is used in the ON of JOIN order_details od before it is "
                      "joined (JOIN products p comes later)", p.failure_reason)
        # In order it is fine; so is an outer query's alias in a subquery's ON.
        self.ok("SELECT o.order_id FROM orders o "
                "JOIN order_details od ON od.order_id = o.order_id "
                "JOIN products p ON p.product_id = od.product_id")
        self.ok("SELECT o.order_id FROM orders o WHERE EXISTS (SELECT 1 FROM "
                "order_details od JOIN products p ON p.product_id = od.product_id "
                "AND od.order_id = o.order_id)")

    def test_join_out_of_order_in_a_correction_gets_one_more_correction(self):
        import contextlib, io
        from unittest import mock
        from sqlagent import agent
        bad_join = ("SELECT c.company_name FROM orders o "
                    "JOIN customers c ON c.custid = o.customer_id")
        out_of_order = ("SELECT c.company_name FROM orders o "
                        "JOIN order_details od ON od.order_id = c.customer_id "
                        "JOIN customers c ON c.customer_id = o.customer_id")
        good = ("SELECT c.company_name FROM orders o "
                "JOIN customers c ON c.customer_id = o.customer_id")
        with mock.patch.object(agent, "generate_sql", return_value=bad_join), \
             mock.patch.object(agent, "correct_sql", side_effect=[out_of_order, good]) as correct, \
             mock.patch.object(agent, "_execute", return_value=([{"n": 1}], [])) as execute, \
             mock.patch.object(agent, "explain_results", return_value="ok"), \
             contextlib.redirect_stdout(io.StringIO()):
            result = agent.run_agent("customers?", self.catalog, [], self.security)
        self.assertIn("before it is joined", correct.call_args_list[1][0][4])
        execute.assert_called_once()
        self.assertFalse(result["blocked"])

    def test_undefined_alias_in_a_correction_gets_one_more_correction(self):
        # AdventureWorks Q67: the correction used an alias (e) it never defined.
        import contextlib, io
        from unittest import mock
        from sqlagent import agent
        bad_join = ("SELECT c.company_name FROM orders o "
                    "JOIN customers c ON c.custid = o.customer_id")
        undefined = "SELECT e.company_name FROM customers c"
        good = "SELECT c.company_name FROM customers c"
        with mock.patch.object(agent, "generate_sql", return_value=bad_join), \
             mock.patch.object(agent, "correct_sql", side_effect=[undefined, good]) as correct, \
             mock.patch.object(agent, "_execute", return_value=([{"n": 1}], [])) as execute, \
             mock.patch.object(agent, "explain_results", return_value="ok"), \
             contextlib.redirect_stdout(io.StringIO()):
            result = agent.run_agent("customers?", self.catalog, [], self.security)
        self.assertIn("QUERY REFERENCE NOT DEFINED", correct.call_args_list[1][0][4])
        execute.assert_called_once()
        self.assertFalse(result["blocked"])

    def test_recursive_with_query_column_list(self):
        self.ok("WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r WHERE n < 5) "
                "SELECT r.n FROM r")
        self.blocked("WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r WHERE n < 5) "
                     "SELECT r.x FROM r", sql_policy.UNRESOLVED)

    def test_lateral_is_not_run(self):
        # What a LATERAL subquery reads isn't checked, so it is refused
        # (as a shape to rewrite, not a security block).
        for sql in ("SELECT c.company_name, x.f FROM customers c "
                    "CROSS JOIN LATERAL (SELECT c.fax AS f) x",
                    "SELECT c.company_name, x.f FROM customers c "
                    "CROSS JOIN LATERAL (SELECT c.city AS f) x"):
            with self.subTest(sql=sql):
                self.blocked(sql, sql_policy.UNRESOLVED)

    def test_values_source(self):
        self.blocked("SELECT v.a FROM (VALUES (1)) AS v(a)", sql_policy.UNRESOLVED)


class RowScopeInside(unittest.TestCase):
    """Row scope still reaches tables inside derived tables and WITH queries."""

    FILTERS = {"public.orders": sqlglot.parse_one("_t.employee_id IN (1, 3)")}

    def test_every_reference_is_filtered(self):
        for query in (
            "SELECT t.n FROM (SELECT COUNT(*) AS n FROM orders) t",
            "WITH RECURSIVE r AS (SELECT order_id FROM orders WHERE order_id = 1 "
            "UNION ALL SELECT o.order_id FROM orders o JOIN r ON o.order_id = r.order_id + 1) "
            "SELECT * FROM r",
            "WITH a AS (SELECT customer_id FROM orders), b AS (SELECT * FROM a) SELECT * FROM b",
        ):
            with self.subTest(query=query):
                out = apply_row_scope(query, self.FILTERS, "postgres")
                tree = sqlglot.parse_one(out, read="postgres")
                for table in tree.find_all(exp.Table):
                    if table.name == "orders":
                        self.assertEqual(table.alias, "_t", out)


if __name__ == "__main__":
    unittest.main()
