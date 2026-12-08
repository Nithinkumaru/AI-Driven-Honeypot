"""AI-Driven Honeypot System for an e-commerce site ("CyberKart").

    python app.py            then open http://127.0.0.1:5001

Every login, sign-up and search is scored by the discriminator. Ordinary visitors use
the real shop; attackers are moved into a fake one filled with generated data, and
everything they do there is logged for the dashboard. Both shops share the same pages
(store.py), so they look alike.
"""
import calendar
import csv
import io
import json
import os
import platform
import re
import secrets
import threading
import time
import webbrowser
from collections import Counter
from functools import wraps
from urllib.parse import urlencode

from dotenv import load_dotenv

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
load_dotenv(os.path.join(BASE_DIR, ".env"))  # before database.py reads its settings

import psutil
import requests
from flask import (Flask, Response, abort, flash, jsonify, redirect, render_template, request,
                   send_from_directory, session, url_for)
from itsdangerous import BadData, URLSafeSerializer

import catalog
import database as db
import gan_models
from features import has_attack_signature
from honeypot_system_hf_merged import HoneypotDiscriminator, HoneypotHFGenerator, parse_scenario
from store import CATEGORY_PICTURES, PRICE_BANDS, SORTS, DecoyStore, RealStore, browse

MODEL_NAMES = ("behaviour_discriminator", "ecommerce_generator")
if not all(os.path.exists(gan_models.model_path(name)) for name in MODEL_NAMES):
    print("First run: training the GAN models (this takes a few minutes)...")
    import train_gan
    train_gan.train_all()

LOG_FILE = os.path.join(db.DATA_DIR, "attack_logs.json")
RETRAIN_FILE = os.path.join(db.DATA_DIR, "retrain_queue.json")
SETTINGS_FILE = os.path.join(db.DATA_DIR, "settings.json")
UPLOAD_DIR = os.path.join(db.DATA_DIR, "uploads")

HF_API_KEY = os.getenv("HF_API_KEY", "").strip()
HF_URL = "https://router.huggingface.co/hf-inference/models/facebook/bart-large-mnli"
LOG_API_KEY = os.getenv("LOG_API_KEY", "").strip()
ADMIN_ROLES = ("Owner", "Manager")
PAYMENT_METHODS = ("Cash on Delivery", "UPI on Delivery")
DELIVERY_FIELDS = ("full_name", "phone", "pincode", "address", "city")
STARTED_AT = time.time()


# ------------------------------------------------------------------------ set-up

def load_secret_key():
    if os.getenv("SECRET_KEY"):
        return os.environ["SECRET_KEY"]
    path = os.path.join(db.DATA_DIR, "secret_key")
    if not os.path.exists(path):
        with open(path, "w", encoding="utf-8") as f:
            f.write(secrets.token_hex(32))
    with open(path, encoding="utf-8") as f:
        return f.read().strip()


def load_settings():
    settings = {"threshold": float(os.getenv("THRESHOLD", "0.8")), "log_normal_activity": True,
                "scenario": {}}
    try:
        with open(SETTINGS_FILE, encoding="utf-8") as f:
            settings.update(json.load(f))
    except (OSError, ValueError):
        pass
    return settings


def save_settings():
    with open(SETTINGS_FILE, "w", encoding="utf-8") as f:
        json.dump(SETTINGS, f, indent=2)


admin_password = os.getenv("ADMIN_PASSWORD", "Admin@123")
db.init_production(
    os.getenv("DEMO_USER", "demo"), os.getenv("DEMO_PASSWORD", "Demo@1234"),
    [(os.getenv("ADMIN_ID", "AD1001"), "Owner", admin_password), ("AD1002", "Manager", admin_password)])
SETTINGS = load_settings()

app = Flask(__name__)
app.secret_key = load_secret_key()
app.config.update(SESSION_COOKIE_SAMESITE="Lax", MAX_CONTENT_LENGTH=3 * 1024 * 1024)

generator = HoneypotHFGenerator(api_key=HF_API_KEY)
generator.ensure_built()
discriminator = HoneypotDiscriminator(threshold=SETTINGS["threshold"],
                                      honeytoken_lookup=generator.is_honeytoken)


# ----------------------------------------------------------------------- logging

_log_lock = threading.Lock()


def log_attack(event_type, ip, user_agent, details):
    entry = {
        "id": secrets.token_hex(6),
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime()),
        "event_type": str(event_type)[:60],
        "ip": str(ip)[:60],
        "user_agent": str(user_agent)[:300],
        "details": details,
    }
    # Append the entry as one JSON line
    with _log_lock, open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")


def read_logs():
    """All log entries, newest first."""
    entries = []
    try:
        with open(LOG_FILE, encoding="utf-8") as f:
            for line in f:
                try:
                    entries.append(json.loads(line))
                except ValueError:
                    continue
    except FileNotFoundError:
        pass
    return entries[::-1]


def safe_value(field, value):
    """Passwords are masked unless they are themselves an attack payload."""
    value = str(value)[:300]
    if field == "password" and value and not has_attack_signature(value):
        return value[0] + "*" * min(len(value) - 1, 10)
    return value


def call_hf_behavior_detection(text):
    """Optional second opinion from Hugging Face zero-shot classification.

    Off unless HF_API_KEY is set. Only a description of the behaviour is sent, never
    user names or passwords. It is logged and does not change the decision.
    """
    if not HF_API_KEY:
        return "unknown", 0.0
    try:
        response = requests.post(
            HF_URL, headers={"Authorization": f"Bearer {HF_API_KEY}"},
            json={"inputs": text, "parameters": {"candidate_labels": ["human", "bot"]}}, timeout=5)
        if response.status_code == 200:
            result = response.json()
            if isinstance(result, list):  # current API: [{"label":..., "score":...}]
                best = max(result, key=lambda r: r["score"])
                return best["label"], float(best["score"])
            return result["labels"][0], float(result["scores"][0])  # older API
    except (requests.RequestException, ValueError, KeyError, TypeError):
        pass
    return "unknown", 0.0


def log_decision(event_type, decision, analysis, fields):
    if decision != "attacker" and not SETTINGS["log_normal_activity"]:
        return
    ip, user_agent = client_details()
    details = {key: safe_value(key, value) for key, value in fields.items()}
    details.update(decision=decision, score=round(analysis["score"], 3),
                   model_score=round(analysis["model_score"], 3), reasons=analysis["reasons"])
    f = analysis["features"]
    behaviour, hf_score = call_hf_behavior_detection(
        f"A visitor made {int(f['attempts_last_minute'])} attempts in the last minute, filled the form in "
        f"{f['seconds_on_form']:.0f} seconds and used "
        f"{'an automated script' if f['tool_user_agent'] else 'a web browser'}.")
    if behaviour != "unknown":
        details.update(hf_behavior=behaviour, hf_score=round(hf_score, 3))
    log_attack(event_type, ip, user_agent, details)


# --------------------------------------------------------- sessions and requests

def client_details():
    return request.remote_addr or "unknown", request.headers.get("User-Agent", "")[:300]


def session_id():
    if "sid" not in session:
        session["sid"] = secrets.token_hex(8)
    return session["sid"]


def make_form_token(sid, issued_at=None):
    """Signed "this form was opened at ..." token. Gives timing and CSRF protection."""
    serializer = URLSafeSerializer(app.secret_key, salt="form-token")
    return serializer.dumps([sid, issued_at or time.time()])


def read_form_token():
    """Returns (is the token genuine and ours?, seconds the form was open)."""
    serializer = URLSafeSerializer(app.secret_key, salt="form-token")
    try:
        sid, issued_at = serializer.loads(request.form.get("form_token", ""))
        age = time.time() - float(issued_at)
    except (BadData, ValueError, TypeError):
        return False, 0.0
    if sid != session.get("sid") or age > 7200:
        return False, 0.0
    return True, max(age, 0.0)


def require_csrf():
    if not read_form_token()[0]:
        abort(400, "This form has expired. Go back, reload the page and try again.")


def hidden_field_value():
    # "website" is the invisible field on our forms; people never see it, bots fill it.
    return request.form.get("website") or request.form.get("honeypot_field") or ""


def analyze(action, inputs):
    token_ok, seconds = read_form_token() if request.method == "POST" else (True, 10.0)
    ip, user_agent = client_details()
    return discriminator.analyze_user_input(
        f"{action} request", session_id(),
        {"ip": ip, "user_agent": user_agent, "headers": request.headers, "inputs": inputs,
         "action": action, "seconds_on_form": seconds, "form_token_ok": token_ok,
         "hidden_field": hidden_field_value()})


def suspicious_value():
    """Checks every value in the address bar, not only the search box."""
    for _, value in list(request.args.items(multi=True))[:10]:
        value = value.strip()[:200]
        if value:
            analysis = analyze("search", {"query": value})
            if analysis["redirect_to_honeypot"]:
                return analysis, value
    return None


def enter_honeypot(enhanced=False, name=""):
    sid = session_id()
    enhanced = enhanced or session.get("enhanced", False)
    # The decoy shop greets the attacker by the harmless start of what they typed,
    # so that it looks as if their login worked.
    match = re.match(r"\s*([A-Za-z][A-Za-z0-9_.]{1,23})", name or "")
    name = match.group(1) if match else session.get("decoy_name", "Customer")
    session.clear()
    session.update(sid=sid, mode="honeypot", enhanced=enhanced, decoy_name=name)


def trap(event_type, analysis, fields):
    """The visitor is an attacker: remember it, log it, move them into the honeypot."""
    discriminator.record_failure(analysis, session_id())
    if session.get("mode") == "honeypot" and not analysis["reasons"]:
        analysis["reasons"] = ["already_in_honeypot"]
    log_decision(event_type, "attacker", analysis, fields)
    repeated = "pattern_repetition" in analysis["reasons"]
    if repeated:
        generator.add_more()
        log_attack("deception_enhanced", *client_details(),
                   {"note": "Same input pattern in several sessions: decoy data enlarged"})
    enter_honeypot(repeated, fields.get("username") or "")


@app.before_request
def watch_requests():
    if request.endpoint in ("static", "uploaded_file"):
        return
    ip, user_agent = client_details()
    discriminator.tracker.record_request(f"{ip}|{user_agent}")
    if session.get("mode") == "honeypot" and request.method == "GET":
        log_attack("honeypot_navigation", ip, user_agent, {"path": request.full_path.rstrip("?")[:200]})


@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "same-origin"
    return response


# -------------------------------------------------------------- page helpers

def image_url(image):
    kind, _, name = (image or "").partition(":")
    if kind == "upload":
        return url_for("uploaded_file", name=name)
    return url_for("static", filename="products/" + (name or "default.svg"))


def url_with(base, chosen, **changes):
    """The address of a product list with some filters changed ("" removes one)."""
    values = {k: v for k, v in dict(chosen, **changes).items() if v not in ("", None)}
    return base + ("?" + urlencode(values) if values else "")


def local_path(value):
    """A "go back to" address, accepted only if it stays on this site."""
    if value and value.startswith("/") and not value.startswith("//") and "\\" not in value:
        return value
    return None


@app.context_processor
def template_helpers():
    return {"form_token": lambda: make_form_token(session_id()), "image_url": image_url,
            "url_with": url_with, "categories": catalog.CATEGORIES, "category_pictures": CATEGORY_PICTURES,
            "max_per_item": db.MAX_PER_ITEM, "waiting_orders": lambda: db.order_counts().get("Pending", 0),
            "delivery_date": lambda: time.strftime("%A, %d %b", time.localtime(time.time() + 4 * 86400))}


@app.template_filter("rupees")
def rupees(value):
    """Indian grouping: 1599999 -> ₹15,99,999."""
    digits = str(abs(int(value)))
    head, tail = re.sub(r"(?<=\d)(?=(\d\d)+$)", ",", digits[:-3]), digits[-3:]
    return ("-" if value < 0 else "") + "₹" + (f"{head},{tail}" if head else tail)


@app.template_filter("nice_date")
def nice_date(value):
    """"2026-12-08 15:30" -> "8 Dec 2026"."""
    try:
        return time.strftime("%d %b %Y", time.strptime(str(value)[:10], "%Y-%m-%d")).lstrip("0")
    except ValueError:
        return value


@app.errorhandler(400)
@app.errorhandler(404)
@app.errorhandler(405)
@app.errorhandler(413)
def error_page(error):
    title, message = {
        404: ("Page not found", "The page you are looking for has moved or never existed."),
        405: ("That did not work", "This page cannot be opened that way."),
        413: ("File too large", "Pictures must be smaller than 3 MB."),
    }.get(error.code, ("That did not work", error.description))
    return render_template("error.html", code=error.code, title=title, message=message), error.code


# ------------------------------------------------------------ login and sign-up

@app.route("/")
def home():
    # Redirect to the login page as the landing page
    return redirect("/login")


@app.route("/signup", methods=["GET", "POST"])
def signup():
    if request.method != "POST":
        return render_template("auth/signup.html", message=None)
    ip, user_agent = client_details()
    username = request.form.get("username", "").strip()
    email = request.form.get("email", "").strip()
    password = request.form.get("password", "")

    def page(message):
        return render_template("auth/signup.html", message=message, username=username, email=email)

    if hidden_field_value():
        log_attack("bot_detected_honeypot_field_signup", ip, user_agent,
                   {"username": username[:100], "email": email[:100]})
        enter_honeypot()
        return redirect("/")
    if not (username or email or password):
        return page("Fields cannot be empty.")

    fields = {"username": username, "email": email, "password": password}
    analysis = analyze("signup", fields)
    if analysis["redirect_to_honeypot"]:
        trap("signup_attempt", analysis, fields)
        return render_template("auth/signup.html", message="Sign-up failed. Please try again.")

    error = None
    if not (username and email and password):
        error = "Fields cannot be empty."
    elif not re.fullmatch(r"[A-Za-z0-9_.\-]{3,30}", username):
        error = "Username: 3-30 letters, digits, dot, dash or underscore."
    elif not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        error = "Please enter a valid email address."
    elif len(password) < 6:
        error = "Password must be at least 6 characters."
    elif not db.create_user(username, email, password):
        error = "That username is already taken."
    if error:
        return page(error)

    log_decision("signup_attempt", "legitimate", analysis, {"username": username})
    flash("Account created. Please log in.", "success")
    return redirect("/login")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method != "POST":
        return render_template("auth/login.html", message=None)
    ip, user_agent = client_details()
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")

    def page(message):
        return render_template("auth/login.html", message=message, username=username)

    # A filled invisible field can only be a bot
    if hidden_field_value():
        log_attack("bot_detected_honeypot_field", ip, user_agent, {"username": username[:100]})
        enter_honeypot()
        return redirect("/")
    if not username and not password:
        return page("Fields cannot be empty.")

    fields = {"username": username, "password": password}
    analysis = analyze("login", fields)
    if analysis["redirect_to_honeypot"] or session.get("mode") == "honeypot":
        trap("login_attempt", analysis, fields)
        return redirect("/product")  # looks like a successful login to the attacker
    if not username or not password:
        return page("Fields cannot be empty.")

    user = db.verify_user(username, password)
    if user:
        log_decision("login_attempt", "legitimate", analysis, {"username": username})
        session.clear()
        session.update(sid=secrets.token_hex(8), mode="user", user_id=user["id"], username=user["username"])
        return redirect("/home")

    discriminator.record_failure(analysis, session_id())
    log_decision("login_attempt", "invalid_credentials", analysis, fields)
    return page("Invalid username or password.")


@app.route("/logout")
def logout():
    was_admin = session.get("mode") == "admin"
    session.clear()
    flash("Logged out successfully.", "success")
    return redirect("/admin/login" if was_admin else "/login")


# ------------------------------------- the shop pages (real shop and honeypot)

def current_store():
    """The shop this visitor is logged in to, or None."""
    if session.get("mode") == "user":
        return RealStore(session["user_id"], session["username"])
    if session.get("mode") == "honeypot":
        return DecoyStore(session, generator.db_path, session.get("decoy_name", "Customer"))
    return None


def window_shop():
    """Decoy shelves for visitors who browse without logging in (mostly scrapers)."""
    return DecoyStore(session, generator.db_path, "Guest", signed_in=False)


def require_user(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if session.get("mode") == "honeypot":
            return redirect("/product")
        if session.get("mode") != "user":
            return redirect("/login")
        return view(*args, **kwargs)
    return wrapper


def require_shopper(view):
    """For the cart and account pages: a customer of either shop."""
    @wraps(view)
    def wrapper(*args, **kwargs):
        shop = current_store()
        if shop is None:
            flash("Please log in to continue.", "info")
            return redirect("/login")
        if request.method == "POST" and shop.kind == "real":
            require_csrf()
        return view(shop, *args, **kwargs)
    return wrapper


def storefront(shop, leak=None):
    products = shop.products()
    args = request.args
    if leak:  # keep the shelves full underneath the "stolen" rows
        args = {name: value for name, value in request.args.items() if name != "q"}
    result = browse(products, args)
    deals = []
    if result["front_page"] and not leak:
        deals = sorted((p for p in products if p["discount"]),
                       key=lambda p: (-p["discount"], -p["rating_count"]))[:10]
    return render_template("store/home.html", shop=shop, result=result, deals=deals, leak=leak,
                           search=request.args.get("q", "").strip()[:200], sorts=SORTS, price_bands=PRICE_BANDS)


@app.route("/home")
@require_user
def store_home():
    bad = suspicious_value()
    if bad:
        analysis, value = bad
        trap("search_attempt", analysis, {"query": value, "username": session.get("username")})
        return redirect(url_for("product", q=value))
    return storefront(current_store())


def decoy_size():
    return 24 if session.get("enhanced") else 10


@app.route("/product")
def product():
    if session.get("mode") == "user":
        return redirect("/home")
    ip, user_agent = client_details()
    # Detect scrapers: arriving with no Referer, or filling the trap parameter
    if request.args.get("honeypot_field") or (
            not request.headers.get("Referer") and session.get("mode") != "honeypot"):
        log_attack("scraper_detected", ip, user_agent, {"note": "Missing Referer or trap parameter filled"})

    search = request.args.get("q", "").strip()[:200]
    bad = suspicious_value()
    leak = None
    if search or bad:
        log_attack("honeypot_query", ip, user_agent,
                   {"query": bad[1] if bad else search, "reasons": bad[0]["reasons"] if bad else []})
    if bad:  # injection: let them "succeed" with fake rows
        leak = generator.generate_fake_response(bad[1], "sql_injection", decoy_size(), default="users")
    return storefront(current_store() or window_shop(), leak)


@app.route("/item/<int(max=1000000000):product_id>")
def item_page(product_id):
    shop = current_store() or window_shop()
    item = shop.product(product_id) or abort(404)
    related = [p for p in shop.products() if p["category"] == item["category"] and p["id"] != item["id"]]
    return render_template("store/product.html", shop=shop, product=item, related=related[:6])


def totals(lines):
    mrp = sum(line["price"] * line["quantity"] for line in lines)
    pay = sum(line["sale_price"] * line["quantity"] for line in lines)
    return {"items": sum(line["quantity"] for line in lines), "mrp": mrp, "pay": pay, "saving": mrp - pay}


@app.route("/cart")
@require_shopper
def cart(shop):
    lines = shop.cart()
    return render_template("store/cart.html", shop=shop, lines=lines, totals=totals(lines))


def note_decoy_action(action, details):
    log_attack("honeypot_action", *client_details(), dict(details, action=action))


@app.route("/cart/add/<int(max=1000000000):product_id>", methods=["POST"])
@require_shopper
def cart_add(shop, product_id):
    item = shop.product(product_id)
    quantity = whole_number("quantity", 1, db.MAX_PER_ITEM) or 1
    added = bool(item) and shop.add(product_id, quantity)
    if added and shop.kind == "decoy":
        note_decoy_action("added to cart", {"product": item["name"], "quantity": quantity})
    message = f"Added to cart: {item['title']}" if added else "Sorry, that item is out of stock."
    if request.headers.get("X-Requested-With") == "fetch":
        return jsonify(ok=added, message=message, count=shop.count())
    if added and request.form.get("buy_now"):
        return redirect("/checkout")
    flash(message, "success" if added else "error")
    return redirect(local_path(request.form.get("next")) or shop.home)


@app.route("/cart/update/<int(max=1000000000):product_id>", methods=["POST"])
@require_shopper
def cart_update(shop, product_id):
    quantity = whole_number("quantity", 0, db.MAX_PER_ITEM)
    if quantity is not None:
        shop.set_quantity(product_id, quantity)
    return redirect("/cart")


@app.route("/cart/remove/<int(max=1000000000):product_id>", methods=["POST"])
@require_shopper
def cart_remove(shop, product_id):
    shop.remove(product_id)
    flash("Item removed from your cart.", "success")
    return redirect("/cart")


@app.route("/account")
@require_shopper
def account(shop):
    return render_template("store/account.html", shop=shop, profile=shop.profile(), orders=shop.orders())


@app.route("/order/<int(max=1000000000):order_id>")
@require_shopper
def order_page(shop, order_id):
    order = shop.order(order_id) or abort(404)
    return render_template("store/order.html", shop=shop, order=order, placed=request.args.get("placed") == "1")


@app.route("/checkout", methods=["GET", "POST"])
def checkout():
    if session.get("mode") == "user":
        return real_checkout(current_store())

    # Everyone else gets the decoy payment page
    shop = current_store() or window_shop()
    if request.method == "POST":
        ip, user_agent = client_details()
        digits = re.sub(r"\D", "", request.form.get("card_number", ""))
        # Card data is masked before logging and the CVV is never stored
        masked = f"{digits[:6]}******{digits[-4:]}" if len(digits) >= 12 else "*" * len(digits)
        event = "bot_detected_honeypot_field_checkout" if hidden_field_value() else "carding_attempt"
        log_attack(event, ip, user_agent, {"card_number": masked})
        return render_template("store/processing.html", shop=shop)
    lines = shop.cart()
    return render_template("store/checkout.html", shop=shop, lines=lines, totals=totals(lines),
                           delivery=shop.delivery() if shop.signed_in else {}, message=None)


def delivery_error(details, method):
    if not all(details.values()):
        return "Please fill in every delivery detail."
    if not re.fullmatch(r"[6-9]\d{9}", details["phone"]):
        return "Enter a 10-digit mobile number."
    if not re.fullmatch(r"[1-9]\d{5}", details["pincode"]):
        return "Enter a 6-digit PIN code."
    if method not in PAYMENT_METHODS:
        return "Please choose a payment method."
    return None


def real_checkout(shop):
    lines = shop.cart()
    details = shop.delivery()
    message = None
    if request.method == "POST":
        require_csrf()
        details = {name: " ".join(request.form.get(name, "").split())[:150] for name in DELIVERY_FIELDS}
        details["phone"] = re.sub(r"^(\+91|0)(?=\d{10}$)", "", re.sub(r"[\s\-]", "", details["phone"]))
        method = request.form.get("payment_method")
        short = next((line for line in lines if line["quantity"] > line["stock"]), None)
        message = delivery_error(details, method)
        if not message and short:
            message = f"Only {short['stock']} left of {short['title']}. Please update your cart."
        if not message:
            address = (f"{details['full_name']}, {details['phone']}\n"
                       f"{details['address']}, {details['city']} - {details['pincode']}")
            order_id = db.place_order(shop.user_id, address, method)
            if order_id:
                db.save_delivery(shop.user_id, details)
                return redirect(url_for("order_page", order_id=order_id, placed=1))
            message = "Your cart is empty."
    return render_template("store/checkout.html", shop=shop, lines=lines, totals=totals(lines),
                           delivery=details, message=message)


# ------------------------------------------------------------- honeypot extras

@app.route("/fake-data")
def fake_data():
    # Decoy API: answers any "query" with generated rows. The SQL is never executed.
    query = request.args.get("query", "SELECT * FROM orders")[:500]
    response = generator.generate_fake_response(query, attack_type="fake_data_generation", record_count=10)
    log_attack("fake_data_served", *client_details(),
               {"query": query, "table": response["table"], "rows": response["rows_returned"]})
    return jsonify(response)


@app.route("/robots.txt")
def robots():
    text = "User-agent: *\nDisallow: /backup.sql\nDisallow: /phpmyadmin\nDisallow: /.env\n"
    return text, 200, {"Content-Type": "text/plain"}


@app.route("/.env")
@app.route("/backup.sql")
@app.route("/phpmyadmin", methods=["GET", "POST"])
@app.route("/wp-login.php", methods=["GET", "POST"])
@app.route("/admin.php", methods=["GET", "POST"])
def decoy_path():
    """Addresses that only scanners ask for. Each visit is logged."""
    details = {"path": request.path, "method": request.method}
    if request.method == "POST":
        details["username"] = request.form.get("username", "")[:100]
        details["password"] = safe_value("password", request.form.get("password", ""))
    log_attack("decoy_path_probe", *client_details(), details)
    enter_honeypot()
    plain = {"Content-Type": "text/plain"}
    if request.path == "/.env":
        bait = generator.generate_fake_data("admin_accounts", record_count=1)[0]
        return (f"APP_ENV=production\nDB_HOST=10.0.3.14\nDB_NAME=cyberkart_prod\n"
                f"DB_USER={bait['username']}\nDB_PASSWORD={bait['password']}\n"), 200, plain
    if request.path == "/backup.sql":
        rows = generator.generate_fake_data("users", record_count=25)
        lines = ["-- CyberKart nightly backup"] + [
            f"INSERT INTO users VALUES ({u['id']}, '{u['username']}', '{u['email']}', '{u['password_hash']}');"
            for u in rows]
        return "\n".join(lines) + "\n", 200, plain
    return render_template("decoy/login.html", failed=request.method == "POST")


@app.route("/api/log_attack", methods=["POST"])
def api_log_attack():
    """Lets another sensor add events. Needs the X-API-Key header (LOG_API_KEY in .env)."""
    supplied = request.headers.get("X-API-Key", "")
    if not LOG_API_KEY or not secrets.compare_digest(supplied.encode(), LOG_API_KEY.encode()):
        return jsonify({"error": "Unauthorized"}), 401
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "No JSON data provided"}), 400
    if not all(field in data for field in ("event_type", "ip", "user_agent", "details")):
        return jsonify({"error": "Missing required fields"}), 400
    details = data["details"]
    if len(json.dumps(details)) > 2000:
        details = json.dumps(details)[:2000]
    log_attack(data["event_type"], data["ip"], data["user_agent"], details)
    return jsonify({"status": "success"}), 200


# --------------------------------------------------------------------- dashboard

LABELS = {
    "sql_injection": "SQL injection",
    "cross_site_scripting": "Cross-site scripting",
    "command_or_path_injection": "Command / path injection",
    "attack_tool": "Hacking tool",
    "brute_force": "Brute force",
    "credential_stuffing": "Credential stuffing",
    "request_flood": "Request flood",
    "pattern_repetition": "Repeated pattern",
    "hidden_field_bot": "Form-filling bot",
    "honeytoken_used": "Used a fake credential",
    "gan_behaviour_anomaly": "GAN: unusual behaviour",
    "already_in_honeypot": "Retry inside honeypot",
    "bot_detected_honeypot_field": "Form-filling bot",
    "bot_detected_honeypot_field_signup": "Form-filling bot",
    "bot_detected_honeypot_field_checkout": "Form-filling bot",
    "scraper_detected": "Scraper / crawler",
    "carding_attempt": "Card testing",
    "decoy_path_probe": "Probed a trap address",
    "honeypot_query": "Query inside honeypot",
    "fake_data_served": "Took fake data",
    "unauthorized_admin_access": "Admin page without login",
}
ATTACK_EVENTS = {key for key in LABELS if key.startswith("bot_")} | {
    "scraper_detected", "carding_attempt", "decoy_path_probe", "honeypot_query",
    "fake_data_served", "unauthorized_admin_access"}
INSIDE_EVENTS = {"honeypot_navigation", "honeypot_action", "deception_enhanced"}


def detection_name(entry):
    """What kind of attack an entry shows, or None."""
    details = entry.get("details")
    if isinstance(details, dict) and details.get("decision") == "attacker":
        reasons = details.get("reasons") or ["gan_behaviour_anomaly"]
        return LABELS.get(reasons[0], reasons[0])
    if entry.get("event_type") in ATTACK_EVENTS:
        return LABELS[entry["event_type"]]
    return None


def kind_of(entry):
    if detection_name(entry):
        return "attack"
    return "honeypot" if entry.get("event_type") in INSIDE_EVENTS else "normal"


def summarise(logs):
    names = [detection_name(entry) for entry in logs]
    attacks = [(entry, name) for entry, name in zip(logs, names) if name]
    return {
        "events": len(logs),
        "attacks": len(attacks),
        "redirected": sum(1 for e, _ in attacks
                          if isinstance(e.get("details"), dict) and e["details"].get("decision") == "attacker"),
        "sources": len({(e.get("ip"), e.get("user_agent")) for e, _ in attacks}),
        "by_type": Counter(name for _, name in attacks).most_common(),
        "top_ips": Counter(e.get("ip") for e, _ in attacks).most_common(5),
    }


def local_time(stamp):
    """Log times are stored in UTC; show them in this computer's time."""
    try:
        return time.localtime(calendar.timegm(time.strptime(stamp, "%Y-%m-%d %H:%M:%S")))
    except (ValueError, TypeError):
        return time.localtime(0)


def attacks_by_hour(logs, hours=12):
    moments = [time.time() - back * 3600 for back in range(hours - 1, -1, -1)]
    counts = Counter(time.strftime("%Y-%m-%d %H", local_time(e.get("timestamp")))
                     for e in logs if detection_name(e))
    return [{"label": time.strftime("%H:00", time.localtime(m)),
             "count": counts[time.strftime("%Y-%m-%d %H", time.localtime(m))]} for m in moments]


def gist(details):
    """The most telling part of an entry, for the one-line view."""
    if not isinstance(details, dict):
        return str(details)
    for key in ("query", "username", "path", "card_number", "product", "note"):
        if details.get(key):
            return f"{key.replace('_', ' ')}: {details[key]}"
    return ""


def week_of_sales(by_day):
    """Seven columns, today last, for the sales chart."""
    days = [time.localtime(time.time() - back * 86400) for back in range(6, -1, -1)]
    return [{"label": time.strftime("%a", d), "date": time.strftime("%d %b", d),
             "total": by_day.get(time.strftime("%Y-%m-%d", d), 0)} for d in days]


@app.route("/dashboard")
def dashboard():
    mode = session.get("mode")
    if mode == "honeypot":  # attackers get a decoy dashboard with invented figures
        summary = generator.summary()
        return render_template("decoy/dashboard.html", name=session.get("decoy_name", "admin"),
                               week=week_of_sales(summary["sales_by_day"]), **summary)
    if mode != "admin":
        log_attack("unauthorized_admin_access", *client_details(), {"path": "/dashboard"})
        return redirect("/admin/login")
    logs = read_logs()
    show = request.args.get("show", "")
    show = show if show in ("attacks", "honeypot", "normal") else ""
    search = request.args.get("q", "").strip()[:100]
    wanted = "attack" if show == "attacks" else show
    rows, counts = [], Counter()
    for entry in logs:
        kind = kind_of(entry)
        counts[kind] += 1
        if wanted and kind != wanted:
            continue
        name = detection_name(entry)
        details = entry.get("details")  # search what was recorded, not the names of the fields
        values = list(details.values()) if isinstance(details, dict) else details
        if search and search.lower() not in json.dumps(
                [entry.get("ip"), entry.get("event_type"), name, values, entry.get("user_agent")],
                ensure_ascii=False).lower():
            continue
        if len(rows) < 200:
            moment = local_time(entry.get("timestamp"))
            rows.append(dict(entry, detection=name, kind=kind, gist=gist(entry.get("details")),
                             clock=time.strftime("%H:%M:%S", moment), day=time.strftime("%d %b", moment)))
    return render_template("admin/security.html", logs=rows, stats=summarise(logs), counts=counts,
                           total=len(logs), hourly=attacks_by_hour(logs), show=show, search=search)


def csv_safe(value):
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
    # A spreadsheet would run a cell starting with these as a formula, and attackers choose the text
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


# ------------------------------------------------------------------------- admin

def require_admin(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if session.get("mode") != "admin":
            log_attack("unauthorized_admin_access", *client_details(), {"path": request.path})
            return redirect("/admin/login")
        if request.method == "POST":
            require_csrf()
        return view(*args, **kwargs)
    return wrapper


@app.route("/dashboard/export.csv")
@require_admin
def dashboard_export():
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["time (UTC)", "detected", "event", "ip", "user agent", "details"])
    for entry in read_logs():
        writer.writerow([csv_safe(value) for value in (
            entry.get("timestamp", ""), detection_name(entry) or "", entry.get("event_type", ""),
            entry.get("ip", ""), entry.get("user_agent", ""), entry.get("details", ""))])
    return Response("\ufeff" + out.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=attack_log.csv"})


@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    role = request.form.get("role", "")
    admin_id = request.form.get("admin_id", "").strip()
    password = request.form.get("password", "")

    def page(message):
        return render_template("auth/admin_login.html", message=message, roles=ADMIN_ROLES,
                               role=role if role in ADMIN_ROLES else ADMIN_ROLES[0], admin_id=admin_id)

    if request.method != "POST":
        return page(None)
    if hidden_field_value():
        log_attack("bot_detected_honeypot_field", *client_details(), {"username": admin_id[:100]})
        enter_honeypot()
        return redirect("/")
    if not admin_id and not password:
        return page("Fields cannot be empty.")

    fields = {"username": admin_id, "password": password}
    analysis = analyze("admin_login", fields)
    if analysis["redirect_to_honeypot"]:
        trap("admin_login_attempt", analysis, fields)
        return redirect("/dashboard")  # the decoy dashboard
    if db.verify_admin(admin_id, password, role):
        log_decision("admin_login_attempt", "legitimate", analysis, {"username": admin_id})
        session.clear()
        session.update(sid=secrets.token_hex(8), mode="admin", username=admin_id, role=role)
        return redirect("/admin")
    discriminator.record_failure(analysis, session_id())
    log_decision("admin_login_attempt", "invalid_credentials", analysis, fields)
    return page("Invalid admin ID, password or role.")


def whole_number(name, low, high):
    try:
        value = int(request.form.get(name, ""))
    except ValueError:
        return None
    return value if low <= value <= high else None


IMAGE_SIGNATURES = {".png": b"\x89PNG", ".jpg": b"\xff\xd8\xff", ".jpeg": b"\xff\xd8\xff",
                    ".gif": b"GIF8", ".webp": b"RIFF"}


def save_upload(file):
    """Returns the stored image reference, "" if no file, or None if it is not an image."""
    if not file or not file.filename:
        return ""
    extension = os.path.splitext(file.filename)[1].lower()
    start = file.stream.read(8)
    file.stream.seek(0)
    if extension not in IMAGE_SIGNATURES or not start.startswith(IMAGE_SIGNATURES[extension]):
        return None
    os.makedirs(UPLOAD_DIR, exist_ok=True)
    name = secrets.token_hex(8) + extension  # never trust the uploaded file's own name
    file.save(os.path.join(UPLOAD_DIR, name))
    return "upload:" + name


def delete_upload(image):
    if image.startswith("upload:"):
        path = os.path.join(UPLOAD_DIR, os.path.basename(image[len("upload:"):]))
        if os.path.exists(path):
            os.remove(path)


@app.route("/uploads/<name>")
def uploaded_file(name):
    return send_from_directory(UPLOAD_DIR, name)


@app.route("/admin")
@require_admin
def admin_panel():
    stats = db.analytics()
    return render_template("admin/overview.html", stats=stats, week=week_of_sales(stats["sales_by_day"]),
                           security=summarise(read_logs()))


@app.route("/admin/products")
@require_admin
def admin_products():
    search = request.args.get("q", "").strip()[:100]
    category = request.args.get("category", "")
    products = db.list_products(search)
    if category in catalog.CATEGORIES:
        products = [p for p in products if p["category"] == category]
    editing = db.get_product(int(request.args["edit"])) if request.args.get("edit", "").isdecimal() else None
    return render_template("admin/products.html", products=products, search=search, category=category,
                           editing=editing, adding=bool(request.args.get("add")),
                           back=url_with("/admin/products", {"q": search, "category": category}))


def product_form():
    """The fields of the add / edit form, or None if they do not make sense."""
    name = " ".join(request.form.get("name", "").split())[:80]
    category = request.form.get("category")
    price = whole_number("price", 1, 10_000_000)
    stock = whole_number("stock", 0, 100_000)
    discount = whole_number("discount", 0, 90) if request.form.get("discount") else 0
    if not name or price is None or stock is None or discount is None or category not in catalog.CATEGORIES:
        return None
    return {"name": name, "category": category, "price": price, "stock": stock, "discount": discount,
            "brand": " ".join(request.form.get("brand", "").split())[:40],
            "description": request.form.get("description", "").strip()[:500]}


FORM_HELP = "Enter a name, a price above 0, a stock of 0 or more and a discount from 0 to 90."
IMAGE_HELP = "The image must be a PNG, JPG, GIF or WEBP file."


@app.route("/admin/product", methods=["POST"])
@require_admin
def admin_add_product():
    fields = product_form()
    image = save_upload(request.files.get("image")) if fields else ""
    if not fields or image is None:
        flash(FORM_HELP if not fields else IMAGE_HELP, "error")
        return redirect("/admin/products?add=1")
    if not image:  # no photo: use a drawn picture if the name says what the thing is
        item = catalog.item_in(fields["name"])
        image = catalog.picture(item) if item else ""
    db.add_product(image=image, **fields)
    flash(f"Product '{fields['name']}' added.", "success")
    return redirect("/admin/products")


@app.route("/admin/product/<int:product_id>/<action>", methods=["POST"])
@require_admin
def admin_product_action(product_id, action):
    item = db.get_product(product_id) or abort(404)
    back = local_path(request.form.get("next")) or "/admin/products"
    if action == "update":
        price = whole_number("price", 1, 10_000_000)
        stock = whole_number("stock", 0, 100_000)
        if price is None or stock is None:
            flash("Price must be above 0 and stock 0 or more.", "error")
        else:
            db.update_product(product_id, price, stock)
            flash(f"'{item['name']}' updated.", "success")
    elif action == "edit":
        fields = product_form()
        image = save_upload(request.files.get("image")) if fields else ""
        if not fields or image is None:
            flash(FORM_HELP if not fields else IMAGE_HELP, "error")
            return redirect(f"/admin/products?edit={product_id}")
        db.edit_product(product_id, **fields)
        if image:
            delete_upload(item["image"])
            db.set_image(product_id, image)
        flash(f"'{fields['name']}' saved.", "success")
    elif action == "delete":
        delete_upload(item["image"])
        db.delete_product(product_id)
        flash(f"'{item['name']}' deleted.", "success")
    elif action == "delete-image":
        delete_upload(item["image"])
        db.set_image(product_id, "")
        flash("Image removed.", "success")
    else:
        abort(404)
    return redirect(back)


@app.route("/admin/orders")
@require_admin
def admin_orders():
    status = request.args.get("status", "")
    status = status if status in ("Pending", "Shipped", "Delivered") else ""
    return render_template("admin/orders.html", orders=db.all_orders(status), status=status,
                           counts=db.order_counts())


@app.route("/admin/order/<int:order_id>/<any(ship, deliver):step>", methods=["POST"])
@require_admin
def admin_order_step(order_id, step):
    (db.mark_shipped if step == "ship" else db.mark_delivered)(order_id)
    flash(f"Order #{order_id} marked as {'shipped' if step == 'ship' else 'delivered'}.", "success")
    return redirect(local_path(request.form.get("next")) or "/admin/orders")


@app.route("/admin/offers", methods=["GET", "POST"])
@require_admin
def admin_offers():
    if request.method == "POST":
        discount = whole_number("discount", 0, 90)
        category = request.form.get("category")
        product_id = whole_number("product_id", 1, 10**9)
        if discount is None or (category not in catalog.CATEGORIES and product_id is None):
            flash("Discount must be between 0 and 90.", "error")
        elif category in catalog.CATEGORIES:
            changed = db.set_category_discount(category, discount)
            flash(f"{discount}% off set for {changed} products in {category}.", "success")
        else:
            db.set_discount(product_id, discount)
            flash("Offer saved.", "success")
        return redirect("/admin/offers")
    return render_template("admin/offers.html", products=db.list_products())


def system_status():
    process = psutil.Process()
    return [
        ("Models", "Discriminator and generator loaded"),
        ("Average classification time", f"{discriminator.average_latency_ms():.1f} ms"
         if discriminator.latencies else "Nothing classified yet"),
        ("CPU in use", f"{psutil.cpu_percent(interval=0.1):.0f}%"),
        ("Computer memory in use", f"{psutil.virtual_memory().percent:.0f}%"),
        ("Memory used by this app", f"{process.memory_info().rss / 1024 ** 2:.0f} MB"),
        ("Running for", f"{(time.time() - STARTED_AT) / 60:.0f} minutes"),
        ("Python / TensorFlow", f"{platform.python_version()} / {gan_models.tf.__version__}"),
        ("Hugging Face check", "On" if HF_API_KEY else "Off (no HF_API_KEY in .env)"),
        ("Events flagged for retraining", str(count_lines(RETRAIN_FILE))),
    ]


def count_lines(path):
    try:
        with open(path, encoding="utf-8") as f:
            return sum(1 for _ in f)
    except FileNotFoundError:
        return 0


@app.route("/admin/settings", methods=["GET", "POST"])
@require_admin
def admin_settings():
    if request.method == "POST":
        if request.form.get("action") == "reset":
            discriminator.tracker.reset()
            flash("Detection memory cleared.", "success")
        else:
            try:
                threshold = float(request.form.get("threshold", ""))
            except ValueError:
                threshold = SETTINGS["threshold"]
            SETTINGS["threshold"] = min(max(threshold, 0.5), 0.99)
            SETTINGS["log_normal_activity"] = bool(request.form.get("log_normal_activity"))
            discriminator.threshold = SETTINGS["threshold"]
            save_settings()
            flash("Settings saved.", "success")
        return redirect("/admin/settings")
    try:
        with open(os.path.join(gan_models.MODEL_DIR, "metrics.json"), encoding="utf-8") as f:
            metrics = json.load(f)
    except (OSError, ValueError):
        metrics = None
    return render_template("admin/settings.html", settings=SETTINGS, status=system_status(), metrics=metrics)


@app.route("/admin/scenario", methods=["GET", "POST"])
@require_admin
def admin_scenario():
    if request.method == "POST":
        scenario = parse_scenario(request.form.get("prompt", "")[:200])
        if request.form.get("category") in catalog.CATEGORIES:
            scenario["category"] = request.form["category"]
        count = whole_number("count", 10, 300) or 80
        generator.build_honeypot(scenario, products=count)
        SETTINGS["scenario"] = scenario
        save_settings()
        flash("Honeypot data regenerated.", "success")
        return redirect("/admin/scenario")
    preview = {table: generator.generate_fake_data(table, record_count=6)
               for table in ("products", "users", "orders", "payments", "admin_accounts")}
    return render_template("admin/scenario.html", scenario=SETTINGS["scenario"], preview=preview)


@app.route("/admin/flag", methods=["POST"])
@require_admin
def admin_flag():
    entry = next((e for e in read_logs() if e.get("id") == request.form.get("event_id")), None)
    if entry:
        label = "legitimate" if request.form.get("label") == "legitimate" else "attacker"
        with open(RETRAIN_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps({"label": label, "event": entry}) + "\n")
        flash(f"Event flagged as {label} for the next retraining.", "success")
    return redirect(local_path(request.form.get("next")) or "/dashboard")


if __name__ == "__main__":
    port = int(os.getenv("PORT", "5001"))
    print(f"\n  Shop:   http://127.0.0.1:{port}\n  Admin:  http://127.0.0.1:{port}/admin/login\n")
    if os.getenv("OPEN_BROWSER"):  # set by run.bat
        threading.Timer(1.5, webbrowser.open, [f"http://127.0.0.1:{port}"]).start()
    # Listens on this computer only; do not expose a student honeypot to a network.
    app.run(host="127.0.0.1", port=port, debug=False)
