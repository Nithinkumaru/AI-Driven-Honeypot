"""The two SQL databases (SQLite).

production.db  - the real shop: customers, products, orders, admins.
honeypot.db    - only invented data, shown to attackers (see honeypot_system_hf_merged.py).

They are separate files, and no honeypot code path ever opens production.db to
answer an attacker. Every query uses "?" parameters, so text typed by a visitor is
never treated as SQL.
"""
import json
import os
import sqlite3
import time
from contextlib import contextmanager

from werkzeug.security import check_password_hash, generate_password_hash

import catalog

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.environ.get("HONEYPOT_DATA_DIR") or os.path.join(BASE_DIR, "data")
PRODUCTION_DB = os.path.join(DATA_DIR, "production.db")
HONEYPOT_DB = os.path.join(DATA_DIR, "honeypot.db")

MAX_PER_ITEM = 10  # the most of one product a customer can put in the cart

# (brand, name, category, price, discount %, rating, number of ratings, stock, item pictured, picture)
SEED_PRODUCTS = [
    ("Novatek", "Novatek Smartphone 5G, 128 GB", "Electronics", 15999, 12, 4.3, 1824, 25, "Smartphone", 1),
    ("Zentra", "Zentra Laptop 14 inch, 16 GB RAM", "Electronics", 45999, 8, 4.4, 642, 25, "Laptop", 1),
    ("Auralis", "Auralis Wireless Headphones", "Electronics", 3499, 30, 4.2, 2310, 25, "Headphones", 1),
    ("Kinetiq", "Kinetiq Everyday Shoes for Men", "Footwear", 2999, 20, 4.0, 915, 25, "Shoes", 1),
    ("Mivora", "Mivora Face Wash with Neem, 150 ml", "Beauty", 499, 15, 4.1, 3012, 25, "Face Wash", 1),
    ("Veltrix", "Veltrix Smartwatch, AMOLED Display", "Electronics", 7999, 38, 4.0, 1456, 25, "Smartwatch", 1),
    ("Trailnest", "Trailnest Backpack 30 L, Water Resistant", "Accessories", 1299, 25, 4.3, 2088, 25, "Backpack", 1),
    ("Orbito", "Orbito Polarised Sunglasses", "Accessories", 1999, 40, 3.9, 534, 25, "Sunglasses", 1),
    ("Pixora", "Pixora Mirrorless Camera, 24 MP", "Electronics", 25999, 10, 4.5, 388, 25, "Camera", 1),
    ("Urbanloom", "Urbanloom Eau de Perfume, 100 ml", "Beauty", 1499, 18, 4.2, 777, 25, "Perfume", 1),
    ("Auralis", "Auralis Wireless Earbuds Pro", "Electronics", 2199, 35, 4.1, 5230, 40, "Wireless Earbuds", 2),
    ("Zentra", "Zentra Bluetooth Speaker, 20 W", "Electronics", 3199, 22, 4.3, 1190, 18, "Bluetooth Speaker", 1),
    ("Novatek", "Novatek Tablet 11 inch, Wi-Fi", "Electronics", 21999, 12, 4.2, 464, 12, "Tablet", 2),
    ("Urbanloom", "Urbanloom Men's Cotton T-Shirt", "Fashion", 449, 40, 4.0, 8642, 120, "Cotton T-Shirt", 1),
    ("Mivora", "Mivora Women's Printed Kurta", "Fashion", 899, 45, 4.2, 3120, 60, "Kurta", 1),
    ("Urbanloom", "Urbanloom Slim Fit Formal Shirt", "Fashion", 1199, 30, 4.1, 1284, 45, "Formal Shirt", 1),
    ("Trailnest", "Trailnest Fleece Hoodie", "Fashion", 1499, 25, 4.3, 905, 38, "Hoodie", 1),
    ("Orbito", "Orbito Regular Fit Jeans", "Fashion", 1699, 35, 3.9, 2241, 50, "Jeans", 1),
    ("Mivora", "Mivora Silk Blend Saree", "Fashion", 2399, 50, 4.4, 1763, 22, "Saree", 1),
    ("Veltrix", "Veltrix Two-Button Blazer", "Fashion", 3799, 28, 4.1, 306, 15, "Blazer", 1),
    ("Kinetiq", "Kinetiq Running Shoes", "Footwear", 3199, 34, 4.4, 2784, 30, "Running Shoes", 1),
    ("Kinetiq", "Kinetiq Casual Sneakers", "Footwear", 2199, 27, 4.1, 1532, 42, "Casual Sneakers", 1),
    ("Trailnest", "Trailnest Leather Boots", "Footwear", 4499, 18, 4.5, 421, 4, "Leather Boots", 1),
    ("Orbito", "Orbito Comfort Flip Flops", "Footwear", 349, 20, 3.8, 6120, 200, "Flip Flops", 1),
    ("Mivora", "Mivora Sunscreen SPF 50, 100 g", "Beauty", 549, 20, 4.3, 4411, 75, "Sunscreen", 1),
    ("Veltrix", "Veltrix Grooming Kit for Men", "Beauty", 2299, 42, 4.0, 689, 20, "Grooming Kit", 1),
    ("Zentra", "Zentra Air Fryer 4.5 L", "Home & Kitchen", 6499, 33, 4.4, 1087, 14, "Air Fryer", 1),
    ("Orbito", "Orbito Mixer Grinder 750 W", "Home & Kitchen", 3499, 26, 4.1, 2455, 25, "Mixer Grinder", 1),
    ("Trailnest", "Trailnest Ergonomic Office Chair", "Home & Kitchen", 8499, 40, 4.2, 538, 5, "Office Chair", 1),
    ("Mivora", "Mivora Cotton Bedsheet with 2 Pillow Covers", "Home & Kitchen", 1099, 48, 4.0, 3904, 66, "Bedsheet", 1),
    ("Zentra", "Zentra Pressure Cooker 5 L", "Home & Kitchen", 1899, 15, 4.3, 1620, 33, "Pressure Cooker", 1),
    ("Veltrix", "Veltrix Analog Watch, Leather Strap", "Accessories", 2999, 45, 4.2, 1349, 27, "Analog Watch", 1),
    ("Trailnest", "Trailnest Cabin Trolley Bag", "Accessories", 4199, 52, 4.1, 872, 16, "Trolley Bag", 1),
    ("Urbanloom", "Urbanloom Leather Wallet", "Accessories", 799, 35, 4.3, 2967, 90, "Wallet", 1),
    ("Pixora", "Pixora Programming Textbook", "Books", 899, 10, 4.6, 512, 40, "Programming Textbook", 1),
    ("Pixora", "Pixora Competitive Exam Guide", "Books", 549, 22, 4.4, 1196, 55, "Exam Guide", 1),
    ("Orbito", "Orbito Notebook Set of 6", "Books", 219, 15, 4.2, 2010, 150, "Notebook Set", 1),
    ("Kinetiq", "Kinetiq Yoga Mat 6 mm", "Sports", 799, 30, 4.3, 1877, 48, "Yoga Mat", 1),
    ("Kinetiq", "Kinetiq Badminton Racket Pair", "Sports", 1599, 38, 4.0, 742, 26, "Badminton Racket", 1),
    ("Trailnest", "Trailnest Hybrid Cycle, 21 Speed", "Sports", 9499, 24, 4.4, 233, 3, "Cycle", 1),
    ("Kinetiq", "Kinetiq Match Football, Size 5", "Sports", 899, 20, 4.2, 654, 35, "Football", 1),
]
# names the first version of this project gave to the first ten products
OLD_NAMES = ["Smartphone", "Laptop", "Headphones", "Shoes", "Face Wash", "Smartwatch", "Backpack",
             "Sunglasses", "Camera", "Perfume"]

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL COLLATE NOCASE,
    email TEXT NOT NULL, password_hash TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS admins (
    admin_id TEXT PRIMARY KEY, role TEXT NOT NULL, password_hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS products (
    id INTEGER PRIMARY KEY, name TEXT NOT NULL, category TEXT NOT NULL, price INTEGER NOT NULL,
    stock INTEGER NOT NULL, discount INTEGER NOT NULL DEFAULT 0, image TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS cart (
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    product_id INTEGER NOT NULL REFERENCES products(id) ON DELETE CASCADE,
    quantity INTEGER NOT NULL, PRIMARY KEY (user_id, product_id));
CREATE TABLE IF NOT EXISTS orders (
    id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id),
    total INTEGER NOT NULL, address TEXT NOT NULL, payment_method TEXT NOT NULL,
    status TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS order_items (
    order_id INTEGER NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
    name TEXT NOT NULL, price INTEGER NOT NULL, quantity INTEGER NOT NULL);
"""
# columns added later; databases made by an earlier version get them without losing data
EXTRA_COLUMNS = {
    "users": {"delivery": "TEXT NOT NULL DEFAULT ''"},
    "products": {"brand": "TEXT NOT NULL DEFAULT ''", "description": "TEXT NOT NULL DEFAULT ''",
                 "rating": "REAL NOT NULL DEFAULT 0", "rating_count": "INTEGER NOT NULL DEFAULT 0"},
    "order_items": {"image": "TEXT NOT NULL DEFAULT ''"},
}


@contextmanager
def connect(path=None):
    connection = sqlite3.connect(path or PRODUCTION_DB, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    try:
        yield connection
        connection.commit()
    finally:
        connection.close()


def query(sql, params=(), path=None):
    with connect(path) as connection:
        return [dict(row) for row in connection.execute(sql, params).fetchall()]


def execute(sql, params=(), path=None):
    with connect(path) as connection:
        return connection.execute(sql, params).lastrowid


def _now():
    return time.strftime("%Y-%m-%d %H:%M:%S")


def _upgrade(connection):
    added = set()
    for table, columns in EXTRA_COLUMNS.items():
        existing = {row["name"] for row in connection.execute(f"PRAGMA table_info({table})")}
        for name, definition in columns.items():
            if name not in existing:
                connection.execute(f"ALTER TABLE {table} ADD COLUMN {name} {definition}")
                added.add(f"{table}.{name}")
    return added


def _stock_shelves(connection):
    """Add the starter catalogue. Products saved by the first version keep their number."""
    for index, product in enumerate(SEED_PRODUCTS):
        brand, name, category, price, discount, rating, ratings, stock, item, variant = product
        if index < len(OLD_NAMES):
            renamed = connection.execute(
                "UPDATE products SET name = ?, brand = ?, rating = ?, rating_count = ?, "
                "discount = CASE WHEN discount = 0 THEN ? ELSE discount END "
                "WHERE id = ? AND name = ? AND brand = ''",
                (name, brand, rating, ratings, discount, index + 1, OLD_NAMES[index])).rowcount
            if renamed:
                continue
        if not connection.execute("SELECT 1 FROM products WHERE name = ?", (name,)).fetchone():
            connection.execute(
                "INSERT INTO products (name, brand, category, price, discount, rating, rating_count, stock, image) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (name, brand, category, price, discount, rating, ratings, stock, catalog.picture(item, variant)))


def init_production(demo_user, demo_password, admins):
    """Create or upgrade the tables, and on first run add the products and accounts.

    admins is a list of (admin_id, role, password).
    """
    os.makedirs(DATA_DIR, exist_ok=True)
    with connect() as connection:
        connection.executescript(SCHEMA)
        added = _upgrade(connection)
        if "products.brand" in added or not connection.execute("SELECT 1 FROM products").fetchone():
            _stock_shelves(connection)
        if not connection.execute("SELECT 1 FROM users").fetchone():
            connection.execute(
                "INSERT INTO users (username, email, password_hash, created_at) VALUES (?, ?, ?, ?)",
                (demo_user, f"{demo_user}@example.com", generate_password_hash(demo_password), _now()))
        if not connection.execute("SELECT 1 FROM admins").fetchone():
            connection.executemany(
                "INSERT INTO admins (admin_id, role, password_hash) VALUES (?, ?, ?)",
                [(i, r, generate_password_hash(p)) for i, r, p in admins])


# ---------------------------------------------------------------------- accounts

def create_user(username, email, password):
    try:
        execute("INSERT INTO users (username, email, password_hash, created_at) VALUES (?, ?, ?, ?)",
                (username, email, generate_password_hash(password), _now()))
        return True
    except sqlite3.IntegrityError:
        return False


def find_user(username):
    rows = query("SELECT * FROM users WHERE username = ?", (username,))
    return rows[0] if rows else None


def get_user(user_id):
    rows = query("SELECT * FROM users WHERE id = ?", (user_id,))
    return rows[0] if rows else None


def verify_user(username, password):
    user = find_user(username)
    return user if user and check_password_hash(user["password_hash"], password) else None


def verify_admin(admin_id, password, role):
    rows = query("SELECT * FROM admins WHERE admin_id = ? AND role = ?", (admin_id, role))
    return bool(rows) and check_password_hash(rows[0]["password_hash"], password)


def save_delivery(user_id, details):
    """Remember the last delivery address, to fill in the form next time."""
    execute("UPDATE users SET delivery = ? WHERE id = ?", (json.dumps(details), user_id))


# ---------------------------------------------------------------------- products

PRODUCT_COLUMNS = "*, price * (100 - discount) / 100 AS sale_price"


def list_products(search=""):
    return query(f"SELECT {PRODUCT_COLUMNS} FROM products "
                 "WHERE name LIKE ? OR category LIKE ? OR brand LIKE ? ORDER BY id",
                 (f"%{search}%",) * 3)


def get_product(product_id):
    rows = query(f"SELECT {PRODUCT_COLUMNS} FROM products WHERE id = ?", (product_id,))
    return rows[0] if rows else None


def add_product(name, category, price, stock, image="", brand="", description="", discount=0):
    return execute("INSERT INTO products (name, category, price, stock, image, brand, description, discount) "
                   "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                   (name, category, price, stock, image, brand, description, discount))


def edit_product(product_id, name, brand, category, price, stock, discount, description):
    execute("UPDATE products SET name = ?, brand = ?, category = ?, price = ?, stock = ?, discount = ?, "
            "description = ? WHERE id = ?",
            (name, brand, category, price, stock, discount, description, product_id))


def update_product(product_id, price, stock):
    execute("UPDATE products SET price = ?, stock = ? WHERE id = ?", (price, stock, product_id))


def set_discount(product_id, discount):
    execute("UPDATE products SET discount = ? WHERE id = ?", (discount, product_id))


def set_category_discount(category, discount):
    """Returns how many products the offer was applied to."""
    with connect() as connection:
        return connection.execute("UPDATE products SET discount = ? WHERE category = ?",
                                  (discount, category)).rowcount


def set_image(product_id, image):
    execute("UPDATE products SET image = ? WHERE id = ?", (image, product_id))


def delete_product(product_id):
    execute("DELETE FROM products WHERE id = ?", (product_id,))


# ----------------------------------------------------------------- cart & orders

def get_cart(user_id):
    return query(
        "SELECT p.*, c.quantity, p.price * (100 - p.discount) / 100 AS sale_price "
        "FROM cart c JOIN products p ON p.id = c.product_id WHERE c.user_id = ? ORDER BY p.id",
        (user_id,))


def cart_count(user_id):
    return query("SELECT COALESCE(SUM(quantity), 0) AS n FROM cart WHERE user_id = ?", (user_id,))[0]["n"]


def add_to_cart(user_id, product_id, quantity=1):
    product = get_product(product_id)
    if not product or product["stock"] < 1:
        return False
    limit = min(product["stock"], MAX_PER_ITEM)
    quantity = max(1, min(quantity, limit))
    execute("INSERT INTO cart (user_id, product_id, quantity) VALUES (?, ?, ?) "
            "ON CONFLICT (user_id, product_id) DO UPDATE SET quantity = MIN(quantity + ?, ?)",
            (user_id, product_id, quantity, quantity, limit))
    return True


def set_cart_quantity(user_id, product_id, quantity):
    product = get_product(product_id)
    if quantity < 1 or not product or product["stock"] < 1:
        remove_from_cart(user_id, product_id)
        return
    execute("UPDATE cart SET quantity = ? WHERE user_id = ? AND product_id = ?",
            (min(quantity, product["stock"], MAX_PER_ITEM), user_id, product_id))


def remove_from_cart(user_id, product_id):
    execute("DELETE FROM cart WHERE user_id = ? AND product_id = ?", (user_id, product_id))


def place_order(user_id, address, payment_method):
    items = get_cart(user_id)
    if not items:
        return None
    total = sum(i["sale_price"] * i["quantity"] for i in items)
    with connect() as connection:
        order_id = connection.execute(
            "INSERT INTO orders (user_id, total, address, payment_method, status, created_at) "
            "VALUES (?, ?, ?, ?, 'Pending', ?)",
            (user_id, total, address, payment_method, _now())).lastrowid
        for item in items:
            connection.execute(
                "INSERT INTO order_items (order_id, name, price, quantity, image) VALUES (?, ?, ?, ?, ?)",
                (order_id, item["name"], item["sale_price"], item["quantity"], item["image"]))
            connection.execute("UPDATE products SET stock = MAX(stock - ?, 0) WHERE id = ?",
                               (item["quantity"], item["id"]))
        connection.execute("DELETE FROM cart WHERE user_id = ?", (user_id,))
    return order_id


def _with_lines(orders):
    for order in orders:
        order["lines"] = query("SELECT * FROM order_items WHERE order_id = ?", (order["id"],))
    return orders


def user_orders(user_id):
    return _with_lines(query("SELECT * FROM orders WHERE user_id = ? ORDER BY id DESC", (user_id,)))


def get_order(order_id):
    orders = _with_lines(query("SELECT * FROM orders WHERE id = ?", (order_id,)))
    return orders[0] if orders else None


def all_orders(status=""):
    sql = "SELECT o.*, u.username FROM orders o JOIN users u ON u.id = o.user_id"
    if status:
        return _with_lines(query(sql + " WHERE o.status = ? ORDER BY o.id DESC", (status,)))
    return _with_lines(query(sql + " ORDER BY o.id DESC"))


def order_counts():
    counts = {row["status"]: row["n"] for row in
              query("SELECT status, COUNT(*) AS n FROM orders GROUP BY status")}
    return dict(counts, All=sum(counts.values()))


def mark_shipped(order_id):
    execute("UPDATE orders SET status = 'Shipped' WHERE id = ? AND status = 'Pending'", (order_id,))


def mark_delivered(order_id):
    execute("UPDATE orders SET status = 'Delivered' WHERE id = ?", (order_id,))


def analytics():
    week_ago = time.strftime("%Y-%m-%d", time.localtime(time.time() - 6 * 86400))
    return {
        "revenue": query("SELECT COALESCE(SUM(total), 0) AS v FROM orders")[0]["v"],
        "orders": query("SELECT COUNT(*) AS v FROM orders")[0]["v"],
        "customers": query("SELECT COUNT(*) AS v FROM users")[0]["v"],
        "pending": query("SELECT COUNT(*) AS v FROM orders WHERE status != 'Delivered'")[0]["v"],
        "top_products": query("SELECT name, MAX(image) AS image, SUM(quantity) AS sold, "
                              "SUM(price * quantity) AS amount FROM order_items "
                              "GROUP BY name ORDER BY sold DESC, amount DESC LIMIT 5"),
        "low_stock": query("SELECT * FROM products WHERE stock <= 5 ORDER BY stock, name LIMIT 6"),
        "recent_orders": query("SELECT o.*, u.username FROM orders o JOIN users u ON u.id = o.user_id "
                               "ORDER BY o.id DESC LIMIT 6"),
        "sales_by_day": {row["day"]: row["total"] for row in
                         query("SELECT substr(created_at, 1, 10) AS day, SUM(total) AS total FROM orders "
                               "WHERE created_at >= ? GROUP BY day", (week_ago,))},
    }
