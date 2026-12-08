# AI-Driven Honeypot System (CyberKart)

An online shop that watches how each visitor behaves. Genuine customers use the real
shop. Attackers are moved, without being told, into a fake shop full of invented data,
and everything they do there is logged on a dashboard.

Built with Python, Flask, TensorFlow and SQLite.

## Run it

| Step | What to do |
|---|---|
| First time only | Double-click `setup.bat` (installs packages, trains the models in about 2 minutes) |
| Every time | Double-click `run.bat`. The shop opens at http://127.0.0.1:5001 |
| Admin side | http://127.0.0.1:5001/admin/login (choose role **Owner**) |

The demo customer and admin logins are in [.env.example](.env.example).

Moving to another computer: copy the folder **without** `.venv` and `data`, install
Python 3.11, then run `setup.bat` there.

## What is on the site

| Side | Pages |
|---|---|
| Customer | Home with offers and categories, search, filters and sorting, product pages, cart, checkout, order tracking, account |
| Admin | Overview with sales, products, orders, offers, attack dashboard, deception data, settings |
| Fake shop | The same shop pages filled with invented data, plus a fake seller dashboard |

It works on a laptop screen and on a phone-sized screen.

## Demonstration, step by step

1. **A genuine customer.** Log in with the demo account. You get the real shop. Search,
   open a product, add it to the cart and check out with any made-up address. You see
   the order tracker. Log out.
2. **An attacker.** On the login page type `admin' OR '1'='1' --` as the username and
   anything as the password. It looks like the login worked, but this is the fake shop.
   It looks the same as the real one on purpose; only the address differs (`/product`
   here, `/home` in the real shop).
3. **Inside the trap.** In the search box type `' UNION SELECT * FROM users --`. The
   attacker "steals" a customer table that is entirely invented. Then buy something and
   pay with the test card `4111 1111 1111 1111`: it says "Processing..." and then
   "Payment declined". Open **Seller dashboard** in the account menu: every figure is fake.
4. **Many attacks at once.** With the site still running, open a second terminal in this
   folder and run:
   ```
   .venv\Scripts\python.exe simulate_attacks.py
   ```
5. **The defender's view.** Log out, log in as admin and open **Attack dashboard**. Then
   show **Deception data** (try the prompt `Diwali sale 30% on shoes in Mysuru`),
   **Settings** (threshold, model scores, system health) and **Orders** (mark the demo
   order shipped; the customer's tracker moves too).
6. **Tests.** Run the test cases:
   ```
   .venv\Scripts\python.exe -m unittest -v test_app
   ```

The real shop takes cash or UPI on delivery, so it never handles a card number. Only the
fake shop asks for a card, which is how card testing is caught.

Between demonstrations:
- A browser that attacked stays in the fake shop until you open http://127.0.0.1:5001/logout
- Repeated wrong passwords are remembered for 10 minutes. **Settings > Clear detection memory**
  resets this.
- To start completely fresh, stop the site and delete the `data` folder.

## How it works

The full decision algorithm, with the rules and worked examples, is in
[ALGORITHM.md](ALGORITHM.md).

```
Visitor logs in, signs up or searches
        |
Behaviour features (attempts, failures, typing time, symbols, SQL/XSS patterns, ...)
        |
GAN discriminator + signature rules  -->  score from 0 to 1
        |
   below 0.8                          0.8 or above
   Real shop (production.db)          Fake shop (honeypot.db, filled by the GAN generator)
                                              |
                                       attack_logs.json  -->  Attack Dashboard
```

**GAN 1, behaviour (semi-supervised GAN).** The generator invents visitor behaviour. The
discriminator must say whether each sample is *legitimate*, *attacker* or *generated*.
Learning to spot generated samples sharpens its idea of what real behaviour looks like.
The generator is trained with feature matching. The live site uses the discriminator.
Searches and other values in the address bar are judged by the signature rules only.

**Why rules as well?** They catch well-known attacks every time and name them on the
dashboard. The network catches behaviour that has no signature, such as scripted guessing.

**GAN 2, shop data (conditional GAN, least-squares loss).** Given a product category, the
generator produces price, stock, rating, quantity and order hour. Brand and item names
come from word lists, because a small GAN cannot write text. The live site uses the
generator.

## Results

Behaviour detection on 5,000 synthetic visitors not used in training (threshold 0.8):

| Detector | Accuracy | Precision | Recall | F1 | False alarms |
|---|---|---|---|---|---|
| GAN discriminator | 98.2% | 99.9% | 96.5% | 98.2% | 0.1% |
| Signature rules alone | 86.0% | 100.0% | 72.1% | 83.8% | 0.0% |
| Both together | 98.2% | 99.9% | 96.5% | 98.2% | 0.1% |

The training and test visitors are **synthetic**, made by `train_gan.py`. These numbers
show the model learned that data. They are not a measure of accuracy against real internet
attackers.

Shop-data GAN, distance between seed and generated values (0 means identical): price 0.02,
stock 0.02, rating 0.04, quantity 0.01, order hour 0.11.

## Where each part of the report is

| Report | Code |
|---|---|
| 5.4.1 AI Classification (Discriminator) | `honeypot_system_hf_merged.py`, `features.py`, `gan_models.py` |
| 5.4.2 Synthetic Data Generation | `HoneypotHFGenerator`, `catalog.py` |
| 5.4.3 Attack Logging and Reporting | `log_attack` and `/dashboard` in `app.py` |
| 5.4.4 Honeypot Interaction and Data Serving | `/product`, `/fake-data`, `/checkout` in `app.py`, `DecoyStore` in `store.py` |
| 5.4.5 Configuration and Monitoring | Admin > Settings |
| 5.4.6 Adaptive AI Control and Scenario | Admin > Deception data, "Mark as attacker/legitimate" buttons |
| Chapter 7 test cases UTC-1 to UTC-11 | `test_app.py` |
| Data preparation and training | `train_gan.py`, `datasets/` |

Two extra defences: **bait credentials** (fake admin logins handed to attackers; using one
is proof of an attack) and **trap addresses** such as `/.env` that only scanners ask for.

## Notes

- **Database:** SQLite, which needs no server.
- **Hugging Face** is optional (put your own token in `.env` as `HF_API_KEY`). It uses the
  `router.huggingface.co` address, sends no names or passwords, and only adds a note to the
  log. It has not been tried with a real token.
- **Hardware:** no GPU or server is needed. It runs on an ordinary laptop.
- All shop brands and product pictures are made up for this project.

## Limitations

- Attempts are counted per IP address and browser, so changing either one avoids the
  counting (attack signatures still apply).
- One careful, human-speed password guess looks exactly like a genuine user.
- The scenario prompt is read by keywords, not by a language model.
- It listens on this computer only and uses Flask's development server. Do not put it on
  the internet as it is.

## Files

| File | Purpose |
|---|---|
| `app.py` | The website: shop, honeypot, admin, dashboard |
| `store.py` | One shop front for the real and the fake shop; search and filters |
| `honeypot_system_hf_merged.py` | Discriminator (decides) and generator (fake data) |
| `gan_models.py` | The two GANs in TensorFlow |
| `features.py` | Behaviour features and attack patterns |
| `catalog.py` | Product categories, names and number scaling |
| `database.py` | Real shop database |
| `train_gan.py` | Makes data, trains, evaluates |
| `simulate_attacks.py` | Demonstration attacker (this computer only) |
| `test_app.py` | 40 tests |
| `templates/` | Pages: `store/` (shop), `auth/` (login), `admin/`, `decoy/` (fake admin) |
| `static/` | Style, small scripts, product pictures |
| `models/`, `datasets/` | Trained models and training data |
| `data/` | Created at run time: databases and logs |
