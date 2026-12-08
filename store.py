"""One shop front, two sets of shelves.

The real shop and the honeypot are drawn by the same pages, so an attacker cannot tell
from the look of a page which one they are in. Only the data differs: RealStore reads
production.db, DecoyStore reads honeypot.db and keeps its cart in the visitor's own
session. Nothing in DecoyStore ever opens production.db.
"""
import hashlib
import json
import math
import re
import time
from collections import Counter

import catalog
import database as db

PAGE_SIZE = 24
SORTS = {
    "recommended": ("Recommended", lambda p: p["id"]),
    "popular": ("Popularity", lambda p: -p["rating_count"]),
    "price_low": ("Price: low to high", lambda p: p["sale_price"]),
    "price_high": ("Price: high to low", lambda p: -p["sale_price"]),
    "discount": ("Biggest discount", lambda p: -p["discount"]),
    "rating": ("Customer rating", lambda p: (-p["rating"], -p["rating_count"])),
    "newest": ("Newest first", lambda p: -p["id"]),
}
PRICE_BANDS = {  # key: (label, lowest, highest)
    "under-500": ("Under ₹500", 0, 499),
    "500-2000": ("₹500 to ₹1,999", 500, 1999),
    "2000-10000": ("₹2,000 to ₹9,999", 2000, 9999),
    "over-10000": ("₹10,000 and above", 10000, 10**9),
}
DISCOUNTS = ("10", "25", "40")
# the picture that stands for each category on the front page
CATEGORY_PICTURES = {
    "Electronics": "smartphone", "Fashion": "hoodie", "Footwear": "runningshoes", "Beauty": "perfume",
    "Home & Kitchen": "mixergrinder", "Accessories": "backpack", "Books": "paperbacknovel", "Sports": "football",
}
FILLER_WORDS = {"for", "the", "a", "an", "and", "or", "of", "in", "with", "under", "below", "buy", "best"}
SAME_AS = {"mobile": "smartphone", "mobiles": "smartphone", "watches": "watch", "tee": "tshirt"}


def present(row):
    """A product in the one shape the pages use, whichever database it came from."""
    name = row["name"]
    first = name.split()[0] if name.split() else ""
    brand = row.get("brand") or (first if first in catalog.BRANDS else "")
    item = catalog.item_in(name)
    description, highlights = catalog.DETAILS.get(item, ("", []))
    ratings = row.get("rating_count")
    if ratings is None:  # honeypot rows carry no count; make a stable, believable one
        ratings = 40 + (row["id"] * 197) % 2400
    return {
        "id": row["id"], "name": name, "brand": brand,
        "title": name[len(brand):].strip() if brand and name.startswith(brand + " ") else name,
        "category": row["category"], "price": row["price"], "discount": row["discount"],
        "sale_price": row["price"] * (100 - row["discount"]) // 100,
        "rating": round(row.get("rating") or 0, 1), "rating_count": ratings, "stock": row["stock"],
        "image": row.get("image") or "", "description": row.get("description") or description,
        "highlights": highlights,
    }


def browse(products, args):
    """Search, filter, sort and page a product list using the values in the address bar."""
    q = args.get("q", "").strip()[:100]
    category = args.get("category") if args.get("category") in catalog.CATEGORIES else ""
    band = args.get("price") if args.get("price") in PRICE_BANDS else ""
    rating = "4" if args.get("rating") == "4" else ""
    off = args.get("off") if args.get("off") in DISCOUNTS else ""
    sort = args.get("sort") if args.get("sort") in SORTS else "recommended"

    found = products
    if q:
        words = re.findall(r"[a-z0-9]+", q.lower().replace("-", ""))
        words = [SAME_AS.get(w, w) for w in words if w not in FILLER_WORDS and len(w) > 1] or words
        scored = []
        for product in found:
            text = f"{product['name']} {product['category']}".lower().replace("-", "")
            scored.append((sum(1 for w in words if w in text or w.rstrip("s") in text.split()), product))
        everything = [p for score, p in scored if words and score == len(words)]
        found = everything or [p for score, p in scored if score]  # else anything partly matching
    counts = Counter(p["category"] for p in found)
    if category:
        found = [p for p in found if p["category"] == category]
    if band:
        _, low, high = PRICE_BANDS[band]
        found = [p for p in found if low <= p["sale_price"] <= high]
    if rating:
        found = [p for p in found if p["rating"] >= 4]
    if off:
        found = [p for p in found if p["discount"] >= int(off)]
    found = sorted(found, key=SORTS[sort][1])

    pages = max(1, math.ceil(len(found) / PAGE_SIZE))
    try:
        page = min(max(int(args.get("page", 1)), 1), pages)
    except ValueError:
        page = 1
    chosen = {"q": q, "category": category, "price": band, "rating": rating, "off": off,
              "sort": sort if sort != "recommended" else ""}
    return {
        "products": found[(page - 1) * PAGE_SIZE:page * PAGE_SIZE], "total": len(found),
        "page": page, "pages": pages, "chosen": {k: v for k, v in chosen.items() if v},
        "counts": counts, "sort": sort,
        "front_page": not any(chosen.values()) and page == 1,
    }


class RealStore:
    """The genuine shop, for a logged-in customer."""
    kind = "real"
    home = "/home"
    signed_in = True

    def __init__(self, user_id, name):
        self.user_id, self.name = user_id, name

    def products(self):
        return [present(row) for row in db.list_products()]

    def product(self, product_id):
        row = db.get_product(product_id)
        return present(row) if row else None

    def cart(self):
        return [dict(present(row), quantity=row["quantity"]) for row in db.get_cart(self.user_id)]

    def count(self):
        return db.cart_count(self.user_id)

    def add(self, product_id, quantity=1):
        return db.add_to_cart(self.user_id, product_id, quantity)

    def set_quantity(self, product_id, quantity):
        db.set_cart_quantity(self.user_id, product_id, quantity)

    def remove(self, product_id):
        db.remove_from_cart(self.user_id, product_id)

    def profile(self):
        user = db.get_user(self.user_id)
        return {"name": user["username"], "email": user["email"], "since": user["created_at"][:10]}

    def delivery(self):
        try:
            return json.loads(db.get_user(self.user_id)["delivery"] or "{}")
        except ValueError:
            return {}

    def orders(self):
        return db.user_orders(self.user_id)

    def order(self, order_id):
        order = db.get_order(order_id)
        return order if order and order["user_id"] == self.user_id else None  # only your own


class DecoyStore:
    """The honeypot: invented products, an invented account and invented orders."""
    kind = "decoy"
    home = "/product"
    ORDER_OFFSET = 10000  # order numbers look as if the shop has been busy

    def __init__(self, session, db_path, name="Customer", signed_in=True):
        self.session, self.db_path = session, db_path
        self.name, self.signed_in = name, signed_in

    def _query(self, sql, params=()):
        return db.query(sql, params, path=self.db_path)

    def products(self):
        return [present(row) for row in self._query("SELECT * FROM products ORDER BY id")]

    def product(self, product_id):
        rows = self._query("SELECT * FROM products WHERE id = ?", (product_id,))
        return present(rows[0]) if rows else None

    # the cart lives in the visitor's own session cookie
    def cart(self):
        lines = []
        for product_id, quantity in self.session.get("cart", {}).items():
            product = self.product(int(product_id))
            if product:
                lines.append(dict(product, quantity=quantity))
        return lines

    def count(self):
        return sum(self.session.get("cart", {}).values())

    def add(self, product_id, quantity=1):
        product = self.product(product_id)
        cart = dict(self.session.get("cart", {}))
        key = str(product_id)
        if not product or product["stock"] < 1 or (key not in cart and len(cart) >= 20):
            return False
        cart[key] = max(1, min(cart.get(key, 0) + quantity, product["stock"], db.MAX_PER_ITEM))
        self.session["cart"] = cart
        return True

    def set_quantity(self, product_id, quantity):
        product = self.product(product_id)
        cart = dict(self.session.get("cart", {}))
        key = str(product_id)
        if key in cart:
            if quantity < 1 or not product:
                del cart[key]
            else:
                cart[key] = min(quantity, max(product["stock"], 1), db.MAX_PER_ITEM)
            self.session["cart"] = cart

    def remove(self, product_id):
        self.set_quantity(product_id, 0)

    # the "account" this visitor believes they have broken into
    def _customer(self):
        """One invented person, the same one for the whole visit."""
        total = self._query("SELECT COUNT(*) AS n FROM users")[0]["n"]
        number = int(hashlib.sha256(self.session.get("sid", "").encode()).hexdigest(), 16) % max(total, 1)
        return self._query("SELECT * FROM users ORDER BY id LIMIT 1 OFFSET ?", (number,))[0]

    def profile(self):
        customer = self._customer()
        since = time.localtime(time.time() - (200 + customer["id"] * 11 % 500) * 86400)
        return {"name": self.name, "email": customer["email"], "since": time.strftime("%Y-%m-%d", since)}

    def delivery(self):
        customer = self._customer()
        number = customer["id"]
        return {"full_name": customer["name"], "phone": re.sub(r"\D", "", customer["phone"])[-10:],
                "pincode": str(560001 + number * 7 % 99), "city": customer["city"],
                "address": f"{number % 90 + 3}, {2 + number % 7}th Cross, Gandhi Nagar"}

    def _order(self, row):
        picture = self._query("SELECT image FROM products WHERE name = ?", (row["product"],))
        place = self.delivery()
        return {
            "id": self.ORDER_OFFSET + row["id"], "total": row["amount"], "status": row["status"],
            "created_at": row["ordered_at"], "payment_method": f"{row['method']} {row['card']}".rstrip(" -"),
            "address": f"{place['full_name']}, {place['phone']}\n{place['address']}, {place['city']} - "
                       f"{place['pincode']}",
            "lines": [{"name": row["product"], "quantity": row["quantity"],
                       "price": row["amount"] // max(row["quantity"], 1),
                       "image": picture[0]["image"] if picture else ""}],
        }

    def _orders(self):
        sql = ("SELECT o.*, p.method, p.card FROM orders o JOIN payments p ON p.order_id = o.id "
               "{} ORDER BY o.ordered_at DESC LIMIT 5")
        customer = self._customer()
        return (self._query(sql.format("WHERE o.user_id = ?"), (customer["id"],))
                or self._query(sql.format("WHERE o.id % 37 = ?"), (customer["id"] % 37,)))

    def orders(self):
        return [self._order(row) for row in self._orders()]

    def order(self, order_id):
        return next((o for o in self.orders() if o["id"] == order_id), None)
