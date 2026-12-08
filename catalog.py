"""E-commerce vocabulary and number scaling shared by the data GAN and the honeypot.

The GAN learns the numbers (price, stock, rating, quantity, hour of order) for each
category. The words (brands, item names) come from the lists below, because a small
GAN is good at number distributions and poor at writing text.
"""
import numpy as np

# category -> items sold in it, with their usual price in rupees
ITEMS = {
    "Electronics": [("Wireless Earbuds", 2200), ("Bluetooth Speaker", 3200), ("Smartwatch", 7500),
                    ("Smartphone", 16000), ("Tablet", 22000), ("Camera", 28000), ("Laptop", 52000)],
    "Fashion": [("Cotton T-Shirt", 450), ("Kurta", 900), ("Formal Shirt", 1200), ("Hoodie", 1500),
                ("Jeans", 1700), ("Saree", 2400), ("Blazer", 3800)],
    "Footwear": [("Flip Flops", 350), ("Sandals", 900), ("Casual Sneakers", 2200),
                 ("Running Shoes", 3200), ("Leather Boots", 4500)],
    "Beauty": [("Lip Balm", 180), ("Face Wash", 350), ("Sunscreen", 550), ("Hair Serum", 700),
               ("Perfume", 1500), ("Grooming Kit", 2300)],
    "Home & Kitchen": [("Storage Box Set", 600), ("Bedsheet", 1100), ("Pressure Cooker", 1900),
                       ("Mixer Grinder", 3500), ("Air Fryer", 6500), ("Office Chair", 8500)],
    "Accessories": [("Phone Case", 300), ("Wallet", 800), ("Backpack", 1300), ("Sunglasses", 1900),
                    ("Analog Watch", 3000), ("Trolley Bag", 4200)],
    "Books": [("Notebook Set", 220), ("Paperback Novel", 350), ("Exam Guide", 550),
              ("Cookbook", 650), ("Programming Textbook", 900)],
    "Sports": [("Skipping Rope", 250), ("Yoga Mat", 800), ("Football", 900),
               ("Badminton Racket", 1600), ("Dumbbell Set", 3200), ("Cycle", 9500)],
}
CATEGORIES = list(ITEMS)

# Invented brand names, so the fake catalogue never impersonates a real company.
BRANDS = ["Novatek", "Zentra", "Urbanloom", "Kinetiq", "Auralis",
          "Veltrix", "Mivora", "Orbito", "Pixora", "Trailnest"]
VARIANTS = ["", "", " Pro", " Lite", " Max", " Plus", " Classic", " Neo"]

NUMERIC = ["price", "stock", "rating", "quantity", "hour"]

# ---------------------------------------------------------- how items are shown

PICTURE_VARIANTS = 3  # static/products/<item>.svg, <item>-2.svg, <item>-3.svg

# item -> (one-line description, highlights) for product pages
DETAILS = {
    "Smartphone": ("A fast 5G phone with a bright display and a battery that lasts the whole day.",
                   ["6.5 inch AMOLED display", "50 MP triple camera", "5000 mAh battery", "1 year warranty"]),
    "Laptop": ("A thin and light laptop for study, office work and everyday multitasking.",
               ["14 inch Full HD screen", "16 GB RAM, 512 GB SSD", "Backlit keyboard", "1 year warranty"]),
    "Headphones": ("Over-ear wireless headphones with soft cushions and deep, clear sound.",
                   ["40 hour battery", "Noise isolation", "Built-in microphone", "Foldable design"]),
    "Wireless Earbuds": ("True wireless earbuds with a pocket charging case.",
                         ["28 hours with case", "Touch controls", "Splash resistant", "Low-latency mode"]),
    "Bluetooth Speaker": ("A portable speaker that fills the room and travels easily.",
                          ["20 W output", "12 hour playback", "Water resistant", "Pairs two phones"]),
    "Smartwatch": ("Tracks your steps, heart rate and sleep, and shows phone alerts on your wrist.",
                   ["AMOLED display", "Heart rate and SpO2", "7 day battery", "100+ sport modes"]),
    "Tablet": ("A large-screen tablet for reading, classes and films.",
               ["11 inch display", "Quad speakers", "8000 mAh battery", "Expandable storage"]),
    "Camera": ("A compact mirrorless camera for sharp photos and smooth video.",
               ["24 MP sensor", "4K video", "Tilting touch screen", "Wi-Fi transfer"]),
    "Cotton T-Shirt": ("A soft, breathable cotton T-shirt for everyday wear.",
                       ["100% cotton", "Regular fit", "Round neck", "Machine washable"]),
    "Kurta": ("A comfortable printed kurta that suits both festivals and daily wear.",
              ["Cotton blend", "Straight cut", "Three-quarter sleeves", "Gentle machine wash"]),
    "Formal Shirt": ("A crisp formal shirt that holds its shape through a long working day.",
                     ["Wrinkle resistant", "Slim fit", "Full sleeves", "Button-down front"]),
    "Hoodie": ("A warm fleece hoodie with a roomy front pocket.",
               ["Soft fleece lining", "Adjustable hood", "Ribbed cuffs", "Unisex fit"]),
    "Jeans": ("Stretch denim jeans that move with you.",
              ["Stretch denim", "Regular fit", "Five pockets", "Colour-fast dye"]),
    "Saree": ("An elegant saree with a woven border, with a matching blouse piece.",
              ["Silk blend", "5.5 m length", "Blouse piece included", "Dry clean recommended"]),
    "Blazer": ("A smart two-button blazer for interviews and occasions.",
               ["Fully lined", "Notch lapel", "Two-button front", "Dry clean only"]),
    "Shoes": ("Comfortable everyday shoes with a cushioned sole.",
              ["Cushioned insole", "Anti-skid sole", "Lace-up", "Lightweight"]),
    "Running Shoes": ("Light running shoes with a springy midsole and a breathable mesh upper.",
                      ["Breathable mesh", "Shock-absorbing sole", "Weighs 260 g", "Reflective trim"]),
    "Casual Sneakers": ("Clean, easy sneakers that go with almost anything.",
                        ["Synthetic upper", "Padded collar", "Rubber sole", "Easy to wipe clean"]),
    "Leather Boots": ("Sturdy leather boots built for rough roads and rainy days.",
                      ["Genuine leather", "Deep-grip sole", "Ankle support", "Water resistant"]),
    "Flip Flops": ("Soft, light flip flops for home and the beach.",
                   ["EVA footbed", "Anti-skid", "Quick drying", "Very light"]),
    "Sandals": ("Adjustable sandals that stay comfortable all day.",
                ["Adjustable straps", "Cushioned footbed", "Durable outsole", "Open design"]),
    "Face Wash": ("A gentle face wash that cleans without drying the skin.",
                  ["For all skin types", "Soap free", "Dermatologically tested", "150 ml"]),
    "Sunscreen": ("A non-greasy sunscreen with broad-spectrum protection.",
                  ["SPF 50 PA+++", "No white cast", "Water resistant", "100 g"]),
    "Lip Balm": ("A moisturising balm for soft, smooth lips.",
                 ["With shea butter", "SPF 15", "No added colour", "4.5 g"]),
    "Hair Serum": ("A light serum that tames frizz and adds shine.",
                   ["With argan oil", "Non-sticky", "Heat protection", "100 ml"]),
    "Perfume": ("A long-lasting fragrance with fresh, warm notes.",
                ["Eau de parfum", "Lasts up to 8 hours", "Spray bottle", "100 ml"]),
    "Grooming Kit": ("Everything for a neat trim, packed in one travel case.",
                     ["Cordless trimmer", "4 comb sizes", "90 minute run time", "Travel case"]),
    "Storage Box Set": ("Stackable boxes that keep shelves and cupboards tidy.",
                        ["Set of 3", "Lids included", "Stackable", "Easy to clean"]),
    "Bedsheet": ("A soft cotton bedsheet with two pillow covers.",
                 ["100% cotton", "Double bed size", "2 pillow covers", "Colour-fast"]),
    "Pressure Cooker": ("A dependable cooker for rice, dal and curries.",
                        ["5 litre capacity", "Works on induction", "Safety valve", "5 year warranty"]),
    "Mixer Grinder": ("A powerful mixer grinder for chutneys, batters and spice powders.",
                      ["750 W motor", "3 stainless jars", "Overload protection", "2 year warranty"]),
    "Air Fryer": ("Crispy snacks with very little oil.",
                  ["4.5 litre basket", "Digital timer", "8 presets", "Dishwasher-safe basket"]),
    "Office Chair": ("A height-adjustable chair with good back support for long hours.",
                     ["Lumbar support", "Height adjustable", "360 degree swivel", "Smooth castors"]),
    "Phone Case": ("A slim case that protects your phone from drops and scratches.",
                   ["Shock-absorbing corners", "Raised camera lip", "Anti-yellowing", "Easy to fit"]),
    "Wallet": ("A slim wallet with room for cards, notes and ID.",
               ["8 card slots", "2 note sections", "ID window", "Gift box"]),
    "Backpack": ("A roomy backpack with a padded laptop sleeve.",
                 ["30 litre capacity", "Fits 15.6 inch laptop", "Water resistant", "Padded straps"]),
    "Sunglasses": ("Polarised glasses that cut glare on bright days.",
                   ["UV400 protection", "Polarised lenses", "Lightweight frame", "Case included"]),
    "Analog Watch": ("A classic dial on a comfortable leather strap.",
                     ["Quartz movement", "Leather strap", "Water resistant to 30 m", "2 year warranty"]),
    "Trolley Bag": ("A hard-shell cabin bag that rolls smoothly through any station.",
                    ["Cabin size", "4 spinner wheels", "Number lock", "Telescopic handle"]),
    "Notebook Set": ("Ruled notebooks with smooth, thick pages.",
                     ["Set of 6", "180 pages each", "A5 size", "Elastic closure"]),
    "Paperback Novel": ("An absorbing story for the weekend or the train.",
                        ["Paperback", "320 pages", "English", "Easy-to-read print"]),
    "Exam Guide": ("Chapter-wise practice with solved papers.",
                   ["Previous years' papers", "Detailed solutions", "Quick revision notes", "Latest syllabus"]),
    "Cookbook": ("Home-style recipes with clear, step-by-step instructions.",
                 ["120 recipes", "Colour photographs", "Hardback", "Beginner friendly"]),
    "Programming Textbook": ("Learn programming from the basics to real projects.",
                             ["Worked examples", "Practice exercises", "Project chapters", "600 pages"]),
    "Skipping Rope": ("A tangle-free rope for quick cardio anywhere.",
                      ["Adjustable length", "Foam grips", "Ball bearings", "Carry pouch"]),
    "Yoga Mat": ("A cushioned, non-slip mat with a carry strap.",
                 ["6 mm thick", "Anti-slip surface", "Carry strap", "Sweat resistant"]),
    "Football": ("A hand-stitched ball for grass and turf.",
                 ["Size 5", "Durable outer", "Holds air well", "All-weather"]),
    "Badminton Racket": ("A light racket pair for fast rallies.",
                         ["Pair of 2", "Aluminium frame", "Pre-strung", "Cover included"]),
    "Dumbbell Set": ("A compact set for strength training at home.",
                     ["2 x 5 kg", "Rubber coated", "Non-slip grip", "Floor friendly"]),
    "Cycle": ("A hybrid cycle for the daily commute and weekend rides.",
              ["21 speed gears", "Front suspension", "Dual disc brakes", "Free basic assembly"]),
}
# longest first, so that "Running Shoes" is recognised before "Shoes"
_BY_LENGTH = sorted(DETAILS, key=len, reverse=True)


def item_in(name):
    """Which kind of item a product name is about, or None."""
    lowered = (name or "").lower()
    return next((item for item in _BY_LENGTH if item.lower() in lowered), None)


def picture(item, variant=1):
    """The image reference of a drawn picture, as stored in the databases."""
    slug = "".join(c for c in (item or "default").lower() if c.isalnum())
    if slug == "default" or variant <= 1:
        return f"static:{slug}.svg"
    return f"static:{slug}-{min(variant, PICTURE_VARIANTS)}.svg"


# Width of one step of each whole-number column after scaling (0 = already continuous).
# Training adds noise of this width, otherwise the discriminator spots real rows just
# because they sit on exact steps.
STEP_WIDTHS = [0.0, 0.0, 0.0, 1 / 5, 1 / 24]


def scale(price, stock, rating, quantity, hour):
    """Squeeze real values into 0..1, which is what the GAN works with."""
    return [(np.log10(price) - 2) / 3,
            np.sqrt(stock / 500),  # square root spreads out the common small values
            (rating - 1) / 4,
            (quantity - 0.5) / 5,
            (hour + 0.5) / 24]


def unscale(row):
    """Turn one GAN output row back into real values."""
    price, stock, rating, quantity, hour = (float(min(max(v, 0.0), 1.0)) for v in row)
    return {
        "price": int(round(10 ** (price * 3 + 2))),
        "stock": int(round(stock ** 2 * 500)),
        "rating": round(rating * 4 + 1, 1),
        "quantity": min(int(quantity * 5), 4) + 1,
        "hour": min(int(hour * 24), 23),
    }


def make_seed_data(count, seed=7):
    """Synthetic "seed" sales records that the data GAN learns from.

    Returns (numbers scaled to 0..1, category index of each row).
    """
    rng = np.random.default_rng(seed)
    categories = rng.integers(0, len(CATEGORIES), count)
    rows = []
    for category in categories:
        items = ITEMS[CATEGORIES[category]]
        base_price = items[rng.integers(len(items))][1]
        price = float(np.clip(base_price * rng.lognormal(0, 0.2), 100, 100_000))
        expensive = price > 8000
        stock = int(np.clip(rng.gamma(2.0, 25 if expensive else 70), 0, 500))
        rating = float(np.clip(rng.normal(4.1, 0.45), 1, 5))
        quantity = 1 if expensive else int(np.clip(1 + rng.poisson(0.7), 1, 5))
        # orders peak in the early afternoon and again in the evening
        hour = rng.normal(14, 2.5) if rng.random() < 0.45 else rng.normal(20.5, 1.5)
        rows.append(scale(price, stock, rating, quantity, int(np.clip(round(hour), 0, 23))))
    return np.array(rows, dtype=np.float32), categories.astype(np.int32)
