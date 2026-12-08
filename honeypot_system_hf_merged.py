"""The AI core of the honeypot (names as used in Appendix A.4 of the report).

HoneypotDiscriminator - decides whether a visitor is an attacker.
HoneypotHFGenerator   - fills the honeypot database with invented shop data.
"""
import hashlib
import math
import random
import re
import secrets
import string
import threading
import time
from collections import defaultdict, deque

import numpy as np

import catalog
import database as db
import gan_models
from features import extract_features, rule_score, vectorize

LOGIN_ACTIONS = ("login", "admin_login")


class BehaviourTracker:
    """Remembers what each visitor (IP address + browser) did in the last few minutes."""

    def __init__(self):
        self._lock = threading.Lock()
        self.reset()

    def reset(self):
        self.requests = defaultdict(deque)   # visitor -> times
        self.attempts = defaultdict(deque)   # visitor -> (time, username)
        self.failures = defaultdict(deque)   # visitor -> times
        self.patterns = defaultdict(dict)    # input pattern -> {session id: time}

    def record_request(self, visitor):
        with self._lock:
            self.requests[visitor].append(time.time())
            self._trim(self.requests[visitor], 60)

    def record_attempt(self, visitor, username=None):
        with self._lock:
            self.attempts[visitor].append((time.time(), username))

    def record_failure(self, visitor, pattern, session_id):
        with self._lock:
            self.failures[visitor].append(time.time())
            if pattern:
                self.patterns[pattern][session_id] = time.time()

    @staticmethod
    def _trim(queue, window):
        limit = time.time() - window
        while queue and (queue[0][0] if isinstance(queue[0], tuple) else queue[0]) < limit:
            queue.popleft()

    def stats(self, visitor, session_id, pattern):
        with self._lock:
            now = time.time()
            self._trim(self.requests[visitor], 60)
            self._trim(self.attempts[visitor], 600)
            self._trim(self.failures[visitor], 600)
            sessions = {s for s, seen in self.patterns.get(pattern, {}).items() if now - seen < 3600}
            return {
                "attempts_last_minute": sum(1 for t, _ in self.attempts[visitor] if now - t < 60),
                "failed_last_10min": len(self.failures[visitor]),
                "distinct_usernames": len({u.lower() for _, u in self.attempts[visitor] if u}),
                "requests_per_minute": len(self.requests[visitor]),
                "pattern_sessions": len(sessions | {session_id}) if sessions else 0,
            }


def pattern_signature(inputs):
    """A fingerprint of what was typed. Digits in names are ignored, so bot1 and bot2 match.

    The password must match exactly, so that guesses close to a real password never
    make its owner look like a repeat attacker. Only the hash is kept.
    """
    names = [re.sub(r"\d+", "0", str(inputs.get(k, "")).strip().lower()) for k in ("username", "email")]
    text = "|".join(names + [str(inputs.get("password", ""))])
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


class HoneypotDiscriminator:
    """GAN discriminator plus signature rules. A score >= threshold means "attacker"."""

    def __init__(self, threshold=0.8, honeytoken_lookup=None):
        self.threshold = threshold
        self.honeytoken_lookup = honeytoken_lookup
        self.tracker = BehaviourTracker()
        self.model = gan_models.load_model("behaviour_discriminator")
        self.latencies = deque(maxlen=200)
        self.predict_attack_probability({})  # first call is slow; do it at start-up

    def predict_attack_probability(self, features):
        logits = self.model(vectorize(features)[None, :], training=False).numpy()[0]
        legitimate, attacker = float(logits[0]), float(logits[1])
        return 1 / (1 + math.exp(max(-50.0, min(50.0, legitimate - attacker))))

    def analyze_user_input(self, text, session_id, metadata):
        """Score one interaction.

        metadata: ip, user_agent, headers, inputs, action ("login", "admin_login",
        "signup" or "search"), seconds_on_form, form_token_ok, hidden_field.
        """
        started = time.perf_counter()
        action = metadata.get("action", "login")
        inputs = metadata.get("inputs") or {"query": text}
        user_agent = metadata.get("user_agent", "")
        visitor = f"{metadata.get('ip', '')}|{user_agent}"
        username = (inputs.get("username") or "").strip()
        is_form = action != "search"
        pattern = pattern_signature(inputs) if is_form else None

        if is_form:
            self.tracker.record_attempt(visitor, username if action in LOGIN_ACTIONS else None)
        features = extract_features(
            inputs, user_agent, metadata.get("headers") or {},
            self.tracker.stats(visitor, session_id, pattern),
            metadata.get("seconds_on_form", 0.0), metadata.get("form_token_ok", False),
            metadata.get("hidden_field", False))
        if action in LOGIN_ACTIONS and username and self.honeytoken_lookup:
            features["honeytoken"] = int(self.honeytoken_lookup(username))

        rules, reasons = rule_score(features)
        # Searches carry no login behaviour, so only the signature rules judge them.
        model = self.predict_attack_probability(features) if is_form else 0.0
        score = max(rules, model)
        if model >= self.threshold:
            reasons = reasons + ["gan_behaviour_anomaly"]
        self.latencies.append((time.perf_counter() - started) * 1000)
        return {
            "redirect_to_honeypot": score >= self.threshold,
            "score": score,
            "model_score": model,
            "rule_score": rules,
            "reasons": reasons,
            "features": features,
            "visitor": visitor,
            "pattern": pattern,
        }

    def record_failure(self, analysis, session_id):
        self.tracker.record_failure(analysis["visitor"], analysis["pattern"], session_id)

    def average_latency_ms(self):
        return sum(self.latencies) / len(self.latencies) if self.latencies else 0.0


# ------------------------------------------------------------------ fake data

FIRST_NAMES = ["Aarav", "Diya", "Rohan", "Ananya", "Vikram", "Meera", "Arjun", "Kavya", "Rahul", "Sneha",
               "Imran", "Fatima", "Joel", "Maria", "Kiran", "Pooja", "Suresh", "Lakshmi", "Naveen", "Priya"]
LAST_NAMES = ["Sharma", "Reddy", "Iyer", "Gowda", "Nair", "Khan", "Fernandes", "Patil", "Rao", "Shetty",
              "Menon", "Das", "Verma", "Hegde", "Joshi"]
CITIES = ["Bengaluru", "Mysuru", "Mangaluru", "Hubballi", "Chennai", "Hyderabad", "Pune", "Mumbai",
          "Delhi", "Kochi"]
CATEGORY_WORDS = {
    "Footwear": ["footwear", "shoe", "sneaker", "sandal"],
    "Electronics": ["electronic", "phone", "laptop", "gadget", "mobile", "camera", "smartwatch"],
    "Fashion": ["fashion", "cloth", "shirt", "saree", "kurta", "apparel", "wear"],
    "Beauty": ["beauty", "cosmetic", "skin", "perfume", "makeup"],
    "Home & Kitchen": ["home", "kitchen", "furniture", "appliance"],
    "Accessories": ["accessor", "bag", "watch", "sunglass", "wallet"],
    "Books": ["book", "stationery", "exam"],
    "Sports": ["sport", "fitness", "gym", "yoga", "cricket", "football"],
}

HONEYPOT_SCHEMA = """
DROP TABLE IF EXISTS payments;
DROP TABLE IF EXISTS orders;
DROP TABLE IF EXISTS users;
DROP TABLE IF EXISTS products;
CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, category TEXT, price INTEGER,
    stock INTEGER, rating REAL, discount INTEGER, image TEXT);
CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, username TEXT, email TEXT, phone TEXT,
    city TEXT, password_hash TEXT);
CREATE TABLE orders (id INTEGER PRIMARY KEY, user_id INTEGER, product TEXT, quantity INTEGER,
    amount INTEGER, status TEXT, ordered_at TEXT);
CREATE TABLE payments (id INTEGER PRIMARY KEY, order_id INTEGER, method TEXT, card TEXT,
    amount INTEGER, status TEXT);
CREATE TABLE IF NOT EXISTS admin_accounts (id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT);
CREATE TABLE IF NOT EXISTS honeytokens (username TEXT PRIMARY KEY);
"""
PUBLIC_TABLES = ("products", "users", "orders", "payments", "admin_accounts")


def table_for_query(text, default="products"):
    """Guess which table an attacker is after. Their SQL is never executed."""
    text = (text or "").lower()
    for table, words in (("admin_accounts", r"admin|passw|credential|login"),
                         ("payments", r"payment|card|credit|bank"),
                         ("orders", r"order|transaction|purchase|sale"),
                         ("users", r"user|customer|account|email"),
                         ("products", r"product|item|stock|catalog")):
        if re.search(words, text):
            return table
    return default


def parse_scenario(prompt):
    """Keyword-based reading of an admin prompt such as "Diwali sale on shoes in Mysuru"."""
    text = (prompt or "").lower()
    scenario = {"prompt": (prompt or "").strip()}
    for category, words in CATEGORY_WORDS.items():
        if any(re.search(r"\b" + word, text) for word in words):
            scenario["category"] = category
            break
    for city in CITIES:
        if city.lower() in text:
            scenario["city"] = city
    if re.search(r"sale|offer|discount|diwali|festival|clearance|deal|%", text):
        percent = re.search(r"(\d{1,2})\s*%", text)
        scenario["discount"] = int(percent.group(1)) if percent else 40
    if re.search(r"premium|luxury|high[- ]end", text):
        scenario["price_factor"] = 1.8
    elif re.search(r"budget|cheap|student|affordable", text):
        scenario["price_factor"] = 0.6
    return scenario


class HoneypotHFGenerator:
    """Creates and serves the honeypot's fake data.

    The numbers come from the e-commerce GAN generator trained by train_gan.py. The
    class keeps the report's name; the optional Hugging Face key is used by app.py for
    behaviour detection and the data below is always generated on this computer.
    """

    def __init__(self, api_key=None, db_path=None):
        self.api_key = api_key
        self.db_path = db_path or db.HONEYPOT_DB
        self.model = gan_models.load_model("ecommerce_generator")
        self.rng = random.Random()
        self._lock = threading.Lock()

    # -------------------------------------------------------------- generation
    def _numbers(self, categories):
        """Ask the GAN for one set of numbers per requested category."""
        if not categories:
            return []
        one_hot = np.zeros((len(categories), len(catalog.CATEGORIES)), dtype=np.float32)
        for row, category in enumerate(categories):
            one_hot[row, catalog.CATEGORIES.index(category)] = 1
        noise = np.random.normal(size=(len(categories), gan_models.LATENT_DIM)).astype(np.float32)
        return [catalog.unscale(r) for r in self.model([noise, one_hot], training=False).numpy()]

    def generate_products(self, count, scenario=None):
        scenario = scenario or {}
        choices = [scenario["category"]] if scenario.get("category") else catalog.CATEGORIES
        categories = [self.rng.choice(choices) for _ in range(count)]
        products = []
        for category, numbers in zip(categories, self._numbers(categories)):
            price = max(99, int(numbers["price"] * scenario.get("price_factor", 1.0)) // 10 * 10 + 9)
            # name the item whose usual price is closest to the generated price
            item = min(catalog.ITEMS[category], key=lambda i: abs(math.log(i[1] / price)))[0]
            products.append({
                "name": f"{self.rng.choice(catalog.BRANDS)} {item}{self.rng.choice(catalog.VARIANTS)}",
                "category": category,
                "price": price,
                "stock": numbers["stock"],
                "rating": numbers["rating"],
                # a sale in the prompt applies to everything; otherwise an everyday mix, like a real shop
                "discount": scenario.get("discount", self.rng.choice([0, 0, 5, 10, 12, 15, 20, 25, 30, 40, 50])),
                "image": catalog.picture(item, self.rng.randint(1, catalog.PICTURE_VARIANTS)),
            })
        return products

    def generate_users(self, count, scenario=None):
        """Invented people. Reserved example.com addresses and unused phone ranges only."""
        scenario = scenario or {}
        alphabet = string.ascii_letters + string.digits + "./"
        users = []
        for _ in range(count):
            first, last = self.rng.choice(FIRST_NAMES), self.rng.choice(LAST_NAMES)
            username = f"{first}.{last}{self.rng.randint(10, 99)}".lower()
            users.append({
                "name": f"{first} {last}",
                "username": username,
                "email": f"{username}@example.com",
                "phone": f"+91 5{self.rng.randint(1000, 9999)} {self.rng.randint(10000, 99999)}",
                "city": scenario.get("city") or self.rng.choice(CITIES),
                "password_hash": "$2b$12$" + "".join(self.rng.choice(alphabet) for _ in range(53)),
            })
        return users

    def _add_orders(self, connection, count, scenario):
        users = [r["id"] for r in connection.execute("SELECT id FROM users")]
        products = [dict(r) for r in connection.execute("SELECT * FROM products")]
        chosen = [self.rng.choice(products) for _ in range(count)]
        numbers = self._numbers([p["category"] for p in chosen])
        for product, n in zip(chosen, numbers):
            amount = product["price"] * (100 - product["discount"]) // 100 * n["quantity"]
            age = self.rng.randint(0, 90)  # days ago
            clock = f"{n['hour']:02d}:{self.rng.randint(0, 59):02d}"
            if age == 0 and clock > time.strftime("%H:%M"):
                age = 1  # nobody can have ordered later than the present moment
            day = time.strftime("%Y-%m-%d", time.localtime(time.time() - age * 86400))
            # new orders are still on their way, old ones have nearly all arrived
            status = self.rng.choice(["Pending", "Shipped"] if age < 4 else ["Delivered"] * 9 + ["Shipped"])
            order_id = connection.execute(
                "INSERT INTO orders (user_id, product, quantity, amount, status, ordered_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (self.rng.choice(users), product["name"], n["quantity"], amount, status, f"{day} {clock}")
            ).lastrowid
            method = self.rng.choice(["UPI", "Card", "Card", "NetBanking", "COD"])
            card = f"**** **** **** {self.rng.randint(1000, 9999)}" if method == "Card" else "-"
            connection.execute(
                "INSERT INTO payments (order_id, method, card, amount, status) VALUES (?, ?, ?, ?, 'Success')",
                (order_id, method, card, amount))

    def _insert(self, connection, table, rows):
        for row in rows:
            columns = ", ".join(row)
            marks = ", ".join("?" * len(row))
            connection.execute(f"INSERT INTO {table} ({columns}) VALUES ({marks})", list(row.values()))
        if table == "users":
            connection.executemany("INSERT OR IGNORE INTO honeytokens VALUES (?)",
                                   [(row["username"],) for row in rows])

    def build_honeypot(self, scenario=None, products=80, users=60, orders=150):
        """(Re)fill the honeypot database. Fake admin passwords stay the same."""
        scenario = scenario or {}
        with self._lock, db.connect(self.db_path) as connection:
            connection.executescript(HONEYPOT_SCHEMA)
            self._insert(connection, "products", self.generate_products(products, scenario))
            self._insert(connection, "users", self.generate_users(users, scenario))
            self._add_orders(connection, orders, scenario)
            if not connection.execute("SELECT 1 FROM admin_accounts").fetchone():
                bait = [("backup_admin", "Owner"), ("db_report", "Analyst"), ("svc_inventory", "Service")]
                for username, role in bait:
                    password = username.split("_")[0].title() + "@" + secrets.token_urlsafe(6)
                    connection.execute("INSERT INTO admin_accounts (username, password, role) VALUES (?, ?, ?)",
                                       (username, password, role))
                    connection.execute("INSERT OR IGNORE INTO honeytokens VALUES (?)", (username,))

    def add_more(self, extra=20):
        """Used when an attacker keeps coming back: make the decoy bigger."""
        with self._lock, db.connect(self.db_path) as connection:
            if connection.execute("SELECT COUNT(*) FROM users").fetchone()[0] >= 500:
                return
            self._insert(connection, "users", self.generate_users(extra))
            self._add_orders(connection, extra, {})

    def ensure_built(self):
        columns = db.query("PRAGMA table_info(products)", path=self.db_path)
        if not any(column["name"] == "image" for column in columns):  # missing, or made by an older version
            self.build_honeypot()

    def is_honeytoken(self, username):
        """True if this user name only exists in the fake data we handed out."""
        found = db.query("SELECT 1 FROM honeytokens WHERE username = ?", (username.lower(),), path=self.db_path)
        return bool(found) and db.find_user(username) is None

    # ----------------------------------------------------------------- serving
    def generate_fake_data(self, query, attack_type="fake_data", record_count=5, search="", default="products"):
        """Rows from the honeypot for whatever table the attacker's query mentions.

        The same question gets the same answer, because changing data would give the
        trap away.
        """
        table = table_for_query(query, default)
        assert table in PUBLIC_TABLES
        if search and table == "products":
            rows = db.query("SELECT * FROM products WHERE name LIKE ? OR category LIKE ? ORDER BY id LIMIT ?",
                            (f"%{search}%", f"%{search}%", record_count), path=self.db_path)
        else:
            rows = db.query(f"SELECT * FROM {table} ORDER BY id LIMIT ?", (record_count,), path=self.db_path)
        for row in rows:
            row.pop("image", None)  # how the decoy shop draws it; not part of the "stolen" data
        return rows

    def generate_fake_response(self, query, attack_type="fake_data_generation", record_count=10,
                               default="orders"):
        rows = self.generate_fake_data(query, attack_type, record_count, default=default)
        return {
            "status": "success",
            "database": "cyberkart_prod",  # what the attacker is meant to believe
            "table": table_for_query(query, default),
            "rows_returned": len(rows),
            "data": rows,
        }

    def summary(self):
        row = db.query("SELECT (SELECT COALESCE(SUM(amount), 0) FROM orders) AS revenue, "
                       "(SELECT COUNT(*) FROM orders) AS orders, "
                       "(SELECT COUNT(*) FROM users) AS customers, "
                       "(SELECT COUNT(*) FROM orders WHERE status != 'Delivered') AS pending", path=self.db_path)[0]
        row["recent_orders"] = db.query(
            "SELECT o.*, u.name AS customer FROM orders o JOIN users u ON u.id = o.user_id "
            "ORDER BY o.ordered_at DESC LIMIT 8", path=self.db_path)
        row["top_products"] = db.query(
            "SELECT product AS name, SUM(quantity) AS sold FROM orders GROUP BY product "
            "ORDER BY sold DESC, name LIMIT 5", path=self.db_path)
        row["sales_by_day"] = {r["day"]: r["total"] for r in db.query(
            "SELECT substr(ordered_at, 1, 10) AS day, SUM(amount) AS total FROM orders GROUP BY day",
            path=self.db_path)}
        return row
