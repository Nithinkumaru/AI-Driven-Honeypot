"""The test cases of Chapter 7 of the report (UTC-1 to UTC-11) plus security checks.

    python -m unittest -v test_app

Uses a temporary data folder, so your real shop data and logs are not touched.
"""
import atexit
import io
import os
import shutil
import tempfile
import time
import unittest

TEMP_DATA = tempfile.mkdtemp(prefix="honeypot-test-")
atexit.register(shutil.rmtree, TEMP_DATA, ignore_errors=True)
os.environ.update(
    HONEYPOT_DATA_DIR=TEMP_DATA, DEMO_USER="demo", DEMO_PASSWORD="Demo@1234", ADMIN_ID="AD1001",
    ADMIN_PASSWORD="Admin@123", LOG_API_KEY="test-key", HF_API_KEY="", THRESHOLD="0.8", SECRET_KEY="test")

import app as site  # noqa: E402  (must come after the settings above)
import database as db  # noqa: E402

BROWSER = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
                  "Chrome/140.0 Safari/537.36",
    "Accept-Language": "en-IN,en;q=0.9",
    "Referer": "http://localhost/login",
}
DEMO = {"username": "demo", "password": "Demo@1234"}
DELIVERY = {"full_name": "Asha K", "phone": "98765 43210", "address": "12 Temple Road",
            "city": "Mysuru", "pincode": "570001", "payment_method": "Cash on Delivery"}
SQL_INJECTION = {"username": "admin' OR '1'='1' --", "password": "anything"}


class SiteTest(unittest.TestCase):
    def setUp(self):
        site.discriminator.tracker.reset()
        if os.path.exists(site.LOG_FILE):
            os.remove(site.LOG_FILE)
        self.client = site.app.test_client()

    def submit(self, url, data, client=None, seconds=6.0, page=None, headers=BROWSER):
        """Send a form the way a person would: open the page, take a few seconds, submit."""
        client = client or self.client
        client.get(page or url, headers=headers)
        with client.session_transaction() as stored:
            sid = stored.setdefault("sid", "test-session")
        token = site.make_form_token(sid, time.time() - seconds)
        return client.post(url, data={**data, "form_token": token}, headers=headers)

    def login_admin(self, client=None):
        reply = self.submit("/admin/login", {"role": "Owner", "admin_id": "AD1001", "password": "Admin@123"},
                            client=client)
        self.assertEqual(reply.location, "/admin")

    def get(self, url, client=None, status=200):
        reply = (client or self.client).get(url, headers=BROWSER)
        self.assertEqual(reply.status_code, status, url)
        return reply.get_data(as_text=True)

    def reasons_logged(self):
        return [r for e in site.read_logs() if isinstance(e["details"], dict)
                for r in e["details"].get("reasons", [])]


class ReportTestCases(SiteTest):
    def test_utc01_login_with_valid_credentials(self):
        reply = self.submit("/login", DEMO)
        self.assertEqual(reply.location, "/home")
        page = self.client.get("/home", headers=BROWSER).get_data(as_text=True)
        self.assertIn("Welcome, demo!", page)
        self.assertIn("Smartphone", page)

    def test_utc02_login_with_invalid_credentials(self):
        reply = self.submit("/login", {"username": "demo", "password": "wrong-password"})
        self.assertIn("Invalid username or password.", reply.get_data(as_text=True))

    def test_utc03_login_with_malicious_data(self):
        reply = self.submit("/login", {"username": "<script>alert(1)</script>", "password": "x"})
        self.assertEqual(reply.location, "/product")

    def test_utc04_malicious_queries_get_fake_data(self):
        page = self.client.get("/product?q=' UNION SELECT * FROM users --", headers=BROWSER)
        self.assertIn("rows from cyberkart_prod.users", page.get_data(as_text=True))
        data = self.client.get("/fake-data?query=SELECT * FROM users", headers=BROWSER).get_json()
        self.assertEqual((data["table"], data["rows_returned"]), ("users", 10))
        self.assertTrue(all(row["email"].endswith("@example.com") for row in data["data"]))

    def test_utc05_login_with_sql_injection(self):
        reply = self.submit("/login", {"username": "admin' OR '1'='1' --", "password": "anything"})
        self.assertEqual(reply.location, "/product")
        page = self.client.get("/product", headers=BROWSER).get_data(as_text=True)
        self.assertIn("Stock: ", page)
        self.assertIn("₹", page)
        self.assertEqual(self.client.get("/home", headers=BROWSER).location, "/product")  # stays trapped

    def test_utc06_empty_email_and_password(self):
        for url in ("/login", "/signup", "/admin/login"):
            reply = self.submit(url, {"username": "", "password": ""})
            self.assertIn("Fields cannot be empty.", reply.get_data(as_text=True), url)

    def test_utc07_attacker_receives_fake_credentials(self):
        bait = self.client.get("/fake-data?query=SELECT * FROM admin_accounts").get_json()["data"][0]
        attacker = site.app.test_client()
        reply = self.submit("/login", {"username": bait["username"], "password": bait["password"]},
                            client=attacker)
        self.assertEqual(reply.location, "/product")
        self.assertIn("honeytoken_used", self.reasons_logged())

    def test_utc08_delete_uploaded_file(self):
        self.login_admin()
        picture = io.BytesIO(b"\x89PNG\r\n\x1a\n" + b"0" * 32)
        self.submit("/admin/product", {"name": "Desk Lamp", "category": "Home & Kitchen", "price": "700",
                                       "stock": "4", "image": (picture, "lamp.png")}, page="/admin")
        product = next(p for p in db.list_products() if p["name"] == "Desk Lamp")
        stored = os.path.join(site.UPLOAD_DIR, product["image"].split(":")[1])
        self.assertTrue(os.path.exists(stored))
        self.submit(f"/admin/product/{product['id']}/delete-image", {}, page="/admin")
        self.assertFalse(os.path.exists(stored))
        db.delete_product(product["id"])

    def test_utc09_decoy_system_redirects_and_logs(self):
        reply = self.submit("/login", {"username": "root; cat /etc/passwd", "password": "x"})
        self.assertEqual(reply.location, "/product")
        entry = next(e for e in site.read_logs() if e["event_type"] == "login_attempt")
        self.assertEqual(entry["details"]["decision"], "attacker")
        self.assertIn("command_or_path_injection", entry["details"]["reasons"])

    def test_utc10_pattern_repetition_enhances_deception(self):
        users_before = db.query("SELECT COUNT(*) AS n FROM users", path=db.HONEYPOT_DB)[0]["n"]
        replies = [self.submit("/login", {"username": "manager", "password": "letmein"},
                               client=site.app.test_client()) for _ in range(3)]
        self.assertEqual([r.location for r in replies], [None, None, "/product"])
        self.assertIn("pattern_repetition", self.reasons_logged())
        users_after = db.query("SELECT COUNT(*) AS n FROM users", path=db.HONEYPOT_DB)[0]["n"]
        self.assertGreater(users_after, users_before)

    def test_utc11_known_attack_pattern(self):
        tool = {**BROWSER, "User-Agent": "sqlmap/1.8#stable"}
        reply = self.submit("/login", {"username": "demo", "password": "x"}, headers=tool)
        self.assertEqual(reply.location, "/product")


class GenuineUsers(SiteTest):
    """False alarms: ordinary behaviour must reach the real shop."""

    def test_a_few_typos_then_the_right_password(self):
        for guess in ("Demo@123", "demo@1234", "Demo1234"):
            self.assertIsNone(self.submit("/login", {"username": "demo", "password": guess}).location)
        self.assertEqual(self.submit("/login", DEMO).location, "/home")

    def test_password_manager_fills_the_form_instantly(self):
        self.assertEqual(self.submit("/login", DEMO, seconds=0.5).location, "/home")

    def test_sign_up_log_in_and_buy(self):
        account = {"username": "asha_k", "email": "asha@example.com", "password": "S3cret!pass"}
        self.assertEqual(self.submit("/signup", account).location, "/login")
        self.assertEqual(self.submit("/login", account).location, "/home")
        self.submit("/cart/add/1", {}, page="/home")
        reply = self.submit("/checkout", DELIVERY)
        self.assertRegex(reply.location, r"^/order/\d+\?placed=1$")
        self.assertIn("Order placed successfully!", self.get(reply.location))
        self.assertIn("Smartphone", self.get("/account"))

    def test_ordinary_searches_are_not_flagged(self):
        self.submit("/login", DEMO)
        for search in ("men's shoes & socks", "headphones under 2,000", "phone or tablet", "O'Brien"):
            reply = self.client.get("/home", query_string={"q": search}, headers=BROWSER)
            self.assertEqual(reply.status_code, 200, search)


class SecurityChecks(SiteTest):
    def test_real_database_cannot_be_injected(self):
        self.assertIsNone(db.verify_user("demo' --", "x"))
        self.assertIsNone(db.verify_user("' OR '1'='1", "' OR '1'='1"))
        self.assertGreater(len(db.list_products("")), 0)
        self.assertEqual(db.list_products("'; DROP TABLE products; --"), [])
        self.assertGreater(len(db.list_products("")), 0)

    def test_hidden_payloads_are_still_recognised(self):
        for payload in ("admin'%20OR%201%3D1--", "1' UNION/**/SELECT password FROM users--",
                        "%253Cscript%253E"):
            site.discriminator.tracker.reset()
            reply = self.submit("/login", {"username": payload, "password": "x"}, client=site.app.test_client())
            self.assertEqual(reply.location, "/product", payload)

    def test_password_guessing_gets_trapped(self):
        for number in range(8):
            self.submit("/login", {"username": "demo", "password": f"guess{number}"})
        self.assertEqual(self.submit("/login", DEMO).location, "/product")

    def test_script_without_a_browser_is_trapped(self):
        reply = self.client.post("/login", data=DEMO, headers={"User-Agent": "python-requests/2.34"})
        self.assertEqual(reply.location, "/product")

    def test_bot_that_fills_the_invisible_field(self):
        self.submit("/login", {**DEMO, "website": "http://spam.example"})
        self.assertEqual(site.read_logs()[0]["event_type"], "bot_detected_honeypot_field")

    def test_secrets_are_not_written_to_the_log(self):
        self.submit("/login", {"username": "demo", "password": "MyRealSecret9"})
        self.client.post("/checkout", data={"card_number": "4111 1111 1111 1111", "exp": "12/30", "cvv": "987"},
                         headers=BROWSER)
        with open(site.LOG_FILE, encoding="utf-8") as f:
            text = f.read()
        self.assertNotIn("MyRealSecret9", text)
        self.assertNotIn("4111111111111111", text)
        card_event = next(e for e in site.read_logs() if e["event_type"] == "carding_attempt")
        self.assertEqual(card_event["details"], {"card_number": "411111******1111"})

    def test_dashboard_needs_admin_and_shows_payloads_harmlessly(self):
        self.assertEqual(self.client.get("/dashboard", headers=BROWSER).location, "/admin/login")
        self.submit("/login", {"username": "<script>alert(1)</script>", "password": "x"},
                    client=site.app.test_client())
        self.login_admin()
        page = self.client.get("/dashboard", headers=BROWSER).get_data(as_text=True)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", page)
        self.assertNotIn("<script>alert(1)</script>", page)

    def test_every_admin_page_opens(self):
        self.submit("/login", SQL_INJECTION, client=site.app.test_client())  # something to show
        self.login_admin()
        for url in ("/admin", "/admin/products", "/admin/products?add=1", "/admin/products?edit=1",
                    "/admin/orders", "/admin/orders?status=Pending", "/admin/offers", "/admin/settings",
                    "/admin/scenario", "/dashboard", "/dashboard?show=attacks&q=admin",
                    "/dashboard?show=honeypot", "/dashboard/export.csv"):
            self.get(url)

    def test_scenario_prompt_changes_the_fake_data(self):
        self.login_admin()
        self.submit("/admin/scenario", {"prompt": "Diwali sale 30% on shoes in Mysuru", "count": "20"})
        products = site.generator.generate_fake_data("products", record_count=20)
        self.assertEqual({p["category"] for p in products}, {"Footwear"})
        self.assertEqual({p["discount"] for p in products}, {30})
        self.assertEqual({u["city"] for u in site.generator.generate_fake_data("users", record_count=5)},
                         {"Mysuru"})

    def test_admin_actions_need_the_form_token(self):
        self.login_admin()
        reply = self.client.post("/admin/product/1/delete", headers=BROWSER)
        self.assertEqual(reply.status_code, 400)
        self.assertIsNotNone(db.get_product(1))

    def test_log_api_needs_the_key(self):
        event = {"event_type": "sensor", "ip": "10.0.0.9", "user_agent": "x", "details": {}}
        self.assertEqual(self.client.post("/api/log_attack", json=event).status_code, 401)
        reply = self.client.post("/api/log_attack", json=event, headers={"X-API-Key": "test-key"})
        self.assertEqual(reply.status_code, 200)

    def test_trap_addresses(self):
        text = self.client.get("/.env", headers=BROWSER).get_data(as_text=True)
        self.assertIn("DB_USER=", text)
        self.assertEqual(site.read_logs()[0]["event_type"], "decoy_path_probe")
        self.assertGreater(site.summarise(site.read_logs())["attacks"], 0)


class ShopFeatures(SiteTest):
    def setUp(self):
        super().setUp()
        self.submit("/login", DEMO)
        db.execute("DELETE FROM cart")

    def test_shop_pages_search_and_filters(self):
        for url in ("/home", "/home?category=Fashion&sort=price_low", "/home?price=500-2000&rating=4&off=25",
                    "/home?page=2", "/item/1", "/cart", "/checkout", "/account"):
            self.get(url)
        page = self.get("/home?q=running+shoes")
        self.assertIn("Results for", page)
        self.assertIn("Running Shoes", page)
        self.assertNotIn("Pressure Cooker", page)
        self.assertIn("No products found", self.get("/home?q=zzzz"))
        for url in ("/item/99999", "/item/99999999999999999999", "/order/99999"):
            self.get(url, status=404)

    def test_cart_quantities_and_add_without_reload(self):
        with self.client.session_transaction() as stored:
            token = site.make_form_token(stored["sid"])
        reply = self.client.post("/cart/add/1", data={"form_token": token, "quantity": "2"},
                                 headers={**BROWSER, "X-Requested-With": "fetch"})
        self.assertEqual((reply.get_json()["ok"], reply.get_json()["count"]), (True, 2))
        self.client.post("/cart/update/1", data={"form_token": token, "quantity": "5"}, headers=BROWSER)
        demo = db.find_user("demo")["id"]
        self.assertEqual(db.cart_count(demo), 5)
        self.client.post("/cart/update/1", data={"form_token": token, "quantity": "0"}, headers=BROWSER)
        self.assertEqual(db.cart_count(demo), 0)
        self.assertEqual(self.client.post("/cart/add/1", headers=BROWSER).status_code, 400)  # no token

    def test_checkout_checks_the_delivery_details(self):
        self.submit("/cart/add/2", {}, page="/home")
        for field, value, message in (("phone", "12345", "10-digit mobile"), ("pincode", "12", "6-digit PIN"),
                                      ("city", "", "every delivery detail"),
                                      ("payment_method", "Card", "payment method")):
            reply = self.submit("/checkout", {**DELIVERY, field: value})
            self.assertIn(message, reply.get_data(as_text=True), field)

    def test_customers_cannot_see_each_others_orders(self):
        self.submit("/cart/add/3", {}, page="/home")
        order = self.submit("/checkout", DELIVERY).location.split("?")[0]
        self.get(order)
        other = site.app.test_client()
        account = {"username": "ravi_m", "email": "ravi@example.com", "password": "S3cret!pass"}
        self.submit("/signup", account, client=other)
        self.submit("/login", account, client=other)
        self.get(order, client=other, status=404)


class DecoyShop(SiteTest):
    def trapped(self):
        self.assertEqual(self.submit("/login", SQL_INJECTION).location, "/product")
        with self.client.session_transaction() as stored:
            return stored["sid"]

    def test_attacker_finds_a_complete_shop(self):
        self.trapped()
        self.assertIn("Welcome, admin!", self.get("/product"))
        self.get("/item/1")
        self.client.post("/cart/add/1", headers=BROWSER)
        self.assertIn("Proceed to checkout", self.get("/cart"))
        self.assertIn('name="card_number"', self.get("/checkout"))  # the card form, not cash on delivery
        self.assertIn("My orders", self.get("/account"))
        self.assertIn("Total revenue", self.get("/dashboard"))
        events = {e["event_type"] for e in site.read_logs()}
        self.assertIn("honeypot_action", events)
        self.assertIn("honeypot_navigation", events)

    def test_honeypot_never_opens_the_real_database(self):
        self.trapped()
        real_connect = db.connect

        def guarded(path=None):
            self.assertEqual(path, db.HONEYPOT_DB, "the honeypot opened the real database")
            return real_connect(path)

        db.connect = guarded
        try:
            for url in ("/product", "/product?q=shoes", "/product?q=' OR 1=1 --", "/item/2", "/cart", "/checkout",
                        "/account", "/dashboard", "/fake-data?query=SELECT * FROM users"):
                self.get(url)
            self.client.post("/cart/add/2", headers=BROWSER)
            self.get("/cart")
            account = self.get("/account")
            if "/order/" in account:
                self.get("/order/" + account.split('href="/order/')[1].split('"')[0])
        finally:
            db.connect = real_connect

    def test_filter_values_are_checked_too(self):
        self.submit("/login", DEMO)
        reply = self.client.get("/home", query_string={"category": "' OR 1=1 --"}, headers=BROWSER)
        self.assertTrue(reply.location.startswith("/product?q="))
        self.assertIn("sql_injection", self.reasons_logged())

    def test_fake_shop_gives_itself_no_obvious_clues(self):
        site.generator.build_honeypot()
        now = time.strftime("%Y-%m-%d %H:%M")
        orders = db.query("SELECT ordered_at FROM orders", path=db.HONEYPOT_DB)
        self.assertTrue(all(o["ordered_at"] <= now for o in orders), "a fake order is dated in the future")
        discounts = {p["discount"] for p in db.query("SELECT discount FROM products", path=db.HONEYPOT_DB)}
        self.assertGreater(len(discounts), 3)  # a mix of offers, like the real shop

    def test_payload_is_never_used_as_the_greeting(self):
        self.submit("/login", {"username": "<script>alert(1)</script>", "password": "x"})
        page = self.get("/product")
        self.assertIn("Welcome, Customer!", page)
        self.assertNotIn("<script>alert(1)</script>", page)


class AdminFeatures(SiteTest):
    def test_order_goes_from_placed_to_delivered(self):
        shopper = site.app.test_client()
        self.submit("/login", DEMO, client=shopper)
        self.submit("/cart/add/4", {}, client=shopper, page="/home")
        order = self.submit("/checkout", DELIVERY, client=shopper).location.split("?")[0]
        number = int(order.rsplit("/", 1)[1])
        self.login_admin()
        for step, status in (("ship", "Shipped"), ("deliver", "Delivered")):
            self.submit(f"/admin/order/{number}/{step}", {}, page="/admin/orders")
            self.assertEqual(db.get_order(number)["status"], status)
        self.assertIn("Delivered", self.get(order, client=shopper))

    def test_edit_product_and_category_offer(self):
        self.login_admin()
        number = db.add_product("Test Lamp", "Home & Kitchen", 500, 3)
        self.submit(f"/admin/product/{number}/edit",
                    {"name": "Zentra Study Lamp", "brand": "Zentra", "category": "Home & Kitchen",
                     "price": "650", "stock": "9", "discount": "10", "description": "Warm light"}, page="/admin")
        product = db.get_product(number)
        self.assertEqual((product["name"], product["stock"], product["sale_price"]), ("Zentra Study Lamp", 9, 585))
        self.submit("/admin/offers", {"category": "Home & Kitchen", "discount": "20"}, page="/admin/offers")
        self.assertEqual(db.get_product(number)["discount"], 20)
        self.submit("/admin/offers", {"category": "Home & Kitchen", "discount": "0"}, page="/admin/offers")
        db.delete_product(number)

    def test_exported_log_cannot_run_formulas_in_a_spreadsheet(self):
        self.client.post("/api/log_attack", headers={"X-API-Key": "test-key"},
                         json={"event_type": "sensor", "ip": "=1+1", "user_agent": "@cmd", "details": "-2"})
        self.login_admin()
        text = self.get("/dashboard/export.csv")
        for cell in ("'=1+1", "'@cmd", "'-2"):
            self.assertIn(cell, text)


class Upgrade(unittest.TestCase):
    def test_data_saved_by_the_first_version_is_kept(self):
        folder = tempfile.mkdtemp(prefix="honeypot-old-")
        self.addCleanup(shutil.rmtree, folder, ignore_errors=True)
        path = os.path.join(folder, "production.db")
        with db.connect(path) as old:
            old.executescript(db.SCHEMA)
            old.executemany("INSERT INTO products (name, category, price, stock, image) VALUES (?, 'x', 100, 7, '')",
                            [(name,) for name in db.OLD_NAMES])
            old.execute("INSERT INTO users (username, email, password_hash, created_at) VALUES ('me', 'a@b.c', 'h', 't')")
            old.execute("INSERT INTO orders (user_id, total, address, payment_method, status, created_at) "
                        "VALUES (1, 100, 'home', 'Cash on Delivery', 'Pending', 't')")
        saved = db.PRODUCTION_DB
        db.PRODUCTION_DB = path
        try:
            for _ in range(2):  # upgrading twice must change nothing the second time
                db.init_production("demo", "Demo@1234", [("AD1001", "Owner", "Admin@123")])
                products = db.list_products()
                self.assertEqual(len(products), len(db.SEED_PRODUCTS))
                self.assertEqual((products[0]["id"], products[0]["stock"]), (1, 7))
                self.assertIn("Smartphone", products[0]["name"])
                self.assertEqual(db.find_user("me")["email"], "a@b.c")
                self.assertEqual(db.get_order(1)["total"], 100)
        finally:
            db.PRODUCTION_DB = saved


if __name__ == "__main__":
    unittest.main()
