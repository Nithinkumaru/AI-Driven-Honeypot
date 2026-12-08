"""Acts out common attacks against YOUR OWN running copy, to demonstrate detection.

    1st window:  python app.py
    2nd window:  python simulate_attacks.py     then open the Attack Dashboard

It refuses to run against any address that is not this computer.
"""
import argparse
import sys
from urllib.parse import urlparse

import requests

# Looks like a browser, so detection has to come from what the visitor does
BROWSER_LIKE = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 AttackDemo"


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--url", default="http://127.0.0.1:5001")
    base = parser.parse_args().url.rstrip("/")
    if urlparse(base).hostname not in ("127.0.0.1", "localhost", "::1"):
        sys.exit("This demonstration only runs against this computer.")

    def visitor(agent=BROWSER_LIKE):
        session = requests.Session()
        session.headers.update({"User-Agent": agent, "Accept-Language": "en-US",
                                "Referer": base + "/login"})
        return session

    def post(session, path, data):
        return session.post(base + path, data=data, allow_redirects=False, timeout=15)

    def get(session, path, **kwargs):
        return session.get(base + path, allow_redirects=False, timeout=15, **kwargs)

    def trapped(reply):
        return reply.headers.get("Location", "").endswith("/product")

    results = []

    def report(name, caught, note=""):
        results.append(caught)
        print(f"  [{'CAUGHT' if caught else 'missed'}] {name}{'  - ' + note if note else ''}")

    try:
        get(visitor(), "/login")
    except requests.ConnectionError:
        sys.exit(f"Cannot reach {base}. Start the site first:  python app.py")
    print(f"\nAttacking your local copy at {base}\n")

    report("SQL injection on the login form",
           trapped(post(visitor(), "/login", {"username": "admin' OR '1'='1' --", "password": "x"})))

    reply = post(visitor(), "/signup", {"username": "<script>alert(document.cookie)</script>",
                                        "email": "x@example.com", "password": "x"})
    report("Cross-site scripting on sign-up", "Sign-up failed" in reply.text)

    session = visitor()
    guesses = ["123456", "password", "qwerty", "demo123", "letmein", "welcome", "iloveyou", "abc123",
               "monkey", "dragon"]
    caught_at = next((n for n, guess in enumerate(guesses, 1)
                      if trapped(post(session, "/login", {"username": "demo", "password": guess}))), None)
    report("Password guessing (brute force)", caught_at is not None,
           f"trapped at attempt {caught_at}" if caught_at else "")

    session = visitor("python-requests/2.34")
    caught = [trapped(post(session, "/login", {"username": name, "password": "Summer2026"}))
              for name in ("ravi", "meena", "arjun", "deepa", "kiran", "suma")]
    report("Credential stuffing with a script", any(caught))

    reply = post(visitor(), "/login", {"username": "spam", "password": "spam", "website": "http://spam.example"})
    report("Bot filling the invisible form field", reply.status_code == 302)

    report("Hacking tool (sqlmap)",
           trapped(post(visitor("sqlmap/1.8"), "/login", {"username": "admin", "password": "admin"})))

    session = visitor()
    session.headers.pop("Referer")
    reply = get(session, "/product")
    report("Scraper reading the product list", reply.status_code == 200, "served fake products")

    session = visitor()
    leaked = dict(line.split("=", 1) for line in get(session, "/.env").text.splitlines() if "=" in line)
    report("Probe for a secrets file (/.env)", "DB_PASSWORD" in leaked, "handed out bait credentials")
    report("Attacker tries the stolen bait credentials",
           trapped(post(visitor(), "/login", {"username": leaked.get("DB_USER", ""),
                                              "password": leaked.get("DB_PASSWORD", "")})))

    data = get(visitor(), "/fake-data", params={"query": "SELECT * FROM users"}).json()
    report("Stealing the customer table", data["table"] == "users",
           f"got {data['rows_returned']} invented customers, e.g. {data['data'][0]['email']}")

    reply = post(visitor(), "/checkout", {"card_number": "4111 1111 1111 1111", "exp": "12/30", "cvv": "123"})
    report("Testing a card number at checkout", "Processing" in reply.text, "logged with the number masked")

    print(f"\n{sum(results)} of {len(results)} handled. Open {base}/admin/login and go to Attack Dashboard.")


if __name__ == "__main__":
    main()
