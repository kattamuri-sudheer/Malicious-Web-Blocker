from flask import Flask, render_template, request
import sqlite3
import random
import string
from flask_mail import Mail, Message
import requests
import re
import os
# ---------------- AI URL REPUTATION SCORING ----------------

def calculate_url_score(url):

    score = 100
    reasons = []

    # Extreme URL Length
    if len(url) > 100:
        score -= 25
        reasons.append("Extreme URL Length")
    elif len(url) > 75:
        score -= 15
        reasons.append("Long URL")

    # Too Many Dots
    if url.count('.') > 3:
        score -= 10
        reasons.append("Too Many Subdomains")

    # Suspicious Keywords
    suspicious_words = [
        # Existing
        "login",
        "verify",
        "bank",
        "secure",
        "update",
        "free",
        "gift",
        "win",
        "bonus",

        # Account Actions
        "verification",
        "billing",
        "activity",
        "validation",

        # Urgency
        "suspend",
        "locked",
        "alert",
        "disabled",
        "refund",
        "signin"
    ]

    for word in suspicious_words:
        if word in url.lower():
            score -= 8
            reasons.append(f"Suspicious Keyword: {word}")

    # IP Address URL
    if re.search(r'\d+\.\d+\.\d+\.\d+', url):
        score -= 25
        reasons.append("IP Address Used Instead Of Domain")

    # Too Many Hyphens
    if url.count('-') > 2:
        score -= 10
        reasons.append("Too Many Hyphens")

    # HTTPS Check
    if not url.startswith("https"):
        score -= 10
        reasons.append("Not Using HTTPS")

    # Suspicious TLD
    suspicious_tlds = [
        ".top",
        ".xyz",
        ".click",
        ".cc",
        ".so",
        ".gq",
        ".tk",
        ".ml"
    ]

    for tld in suspicious_tlds:
        if tld in url.lower():
            score -= 15
            reasons.append(f"Suspicious TLD Detected ({tld})")

    # Too Many Subdomains
    if url.count('.') >= 5:
        score -= 15
        reasons.append("Excessive Subdomain Count")

    # Double Extension
    if re.search(r'\.(pdf|doc|docx|jpg|png|txt)\.(exe|bat|scr|js)$', url.lower()):
        score -= 30
        reasons.append("Double File Extension Detected")

    # URL Encoding Abuse
    encoded_count = url.count('%')
    if encoded_count > 3:
        score -= 15
        reasons.append("Encoded Character Obfuscation")

    # @ Symbol Attack
    if '@' in url:
        score -= 25
        reasons.append("@ Symbol Obfuscation Attack")

    # Open Redirect Parameters
    redirect_keywords = [
        "redirect=",
        "url=",
        "next=",
        "forward="
    ]

    for item in redirect_keywords:
        if item in url.lower():
            score -= 15
            reasons.append("Possible Open Redirect")

    # URL Shorteners
    shorteners = [
        "bit.ly",
        "tinyurl.com",
        "goo.gl",
        "t.co",
        "ow.ly",
        "is.gd"
    ]

    for shortener in shorteners:
        if shortener in url.lower():
            score -= 20
            reasons.append("URL Shortener Used")

    # Trusted Brand Abuse
    brands = [
        "google",
        "amazon",
        "paypal",
        "facebook",
        "microsoft",
        "apple",
        "instagram",
        "netflix"
    ]

    for brand in brands:
        if brand in url.lower():
            score -= 10
            reasons.append(f"Trusted Brand Name Found ({brand})")

    # Common Typosquatting
    fake_brands = [
        "goggle",
        "gooogle",
        "amaz0n",
        "facebok",
        "paypa1",
        "microsoft",
        "instagrarn"
    ]

    for fake in fake_brands:
        if fake in url.lower():
            score -= 30
            reasons.append(f"Possible Typosquatting ({fake})")

    score = max(score, 0)

    return score, reasons


def get_risk_level(score):

    if score >= 80:
        return "SAFE 🟢"

    elif score >= 50:
        return "SUSPICIOUS 🟡"

    else:
        return "MALICIOUS 🔴"




# ---------------- HOSTS FILE FUNCTION ----------------

def add_to_hosts(website):

    hosts_path = r"C:\Windows\System32\drivers\etc\hosts"
    redirect_ip = "127.0.0.1"

    with open(hosts_path, "r+") as file:

        content = file.read()

        if website not in content:

            file.write(f"\n{redirect_ip} {website}")
            file.write(f"\n{redirect_ip} www.{website}")
def remove_from_hosts(website):
    
    hosts_path = r"C:\Windows\System32\drivers\etc\hosts"

    with open(hosts_path, "r") as file:
        lines = file.readlines()

    with open(hosts_path, "w") as file:

        for line in lines:

            if website not in line and f"www.{website}" not in line:
                file.write(line)

# ---------------- FLASK APP ----------------

app = Flask(__name__)

# Resolve absolute DB path to avoid multiple DB files
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "database.db")

# ---------------- EMAIL CONFIG ----------------

app.config['MAIL_SERVER'] = 'smtp.gmail.com'
app.config['MAIL_PORT'] = 587
app.config['MAIL_USE_TLS'] = True

app.config['MAIL_USERNAME'] = 'korivipallibhuvan@gmail.com'

# REPLACE WITH NEW APP PASSWORD
app.config['MAIL_PASSWORD'] = 'yhoclgsyghgwvwwt'

mail = Mail(app)
VT_API_KEY = "ccdaca57540b0a4bd825963e502ea093974bfd7cc3c7c94393823a58b749db3d"
def check_website_reputation(domain):
    
    url = f"https://www.virustotal.com/api/v3/domains/{domain}"

    headers = {
        "x-apikey": VT_API_KEY
    }

    response = requests.get(url, headers=headers)

    if response.status_code != 200:
        return None

    data = response.json()

    stats = data["data"]["attributes"]["last_analysis_stats"]

    malicious = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)

    return malicious, suspicious

# ---------------- MODAL SCRIPT BUILDER ----------------

def build_modal_script(icon, title, line1, line2, line3=""):
    return f"""
    <script>
    document.addEventListener('DOMContentLoaded', function() {{
        showModal({icon!r}, {title!r}, {line1!r}, {line2!r}, {line3!r});
    }});
    </script>
    """

# ---------------- DATABASE ----------------

def init_db():
    
    with sqlite3.connect(DB_PATH, timeout=10) as conn:

        cursor = conn.cursor()

        cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            password TEXT
        )
        ''')

        cursor.execute('''
        CREATE TABLE IF NOT EXISTS stats (
            id INTEGER PRIMARY KEY,
            blocked_sites INTEGER DEFAULT 0,
            safe_urls INTEGER DEFAULT 0,
            malicious_urls INTEGER DEFAULT 0
        )
        ''')

        cursor.execute(
            "INSERT OR IGNORE INTO stats(id) VALUES(1)"
        )

        conn.commit()
    conn.close()

init_db()


def get_dashboard_stats():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    cursor.execute("SELECT COUNT(*) FROM users")
    total_users = cursor.fetchone()[0]

    cursor.execute("""
        SELECT blocked_sites,
               safe_urls,
               malicious_urls
        FROM stats
        WHERE id=1
    """)

    stats = cursor.fetchone() or (0, 0, 0)
    conn.close()

    return {
        'total_users': total_users,
        'blocked_sites': stats[0],
        'safe_urls': stats[1],
        'malicious_urls': stats[2]
    }

# ---------------- HOME ----------------

@app.route('/')
def home():

    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    cursor.execute("SELECT COUNT(*) FROM users")
    total_users = cursor.fetchone()[0]

    cursor.execute("""
        SELECT blocked_sites,
               safe_urls,
               malicious_urls
        FROM stats
        WHERE id=1
    """)

    stats = cursor.fetchone() or (0, 0, 0)

    print("TOTAL USERS =", total_users)
    print("STATS =", stats)

    conn.close()

    return render_template('index.html', **get_dashboard_stats())

# ---------------- REGISTER ----------------

@app.route('/register', methods=['POST'])
def register():

    email = request.form['email']

    try:
        with sqlite3.connect(DB_PATH, timeout=10) as conn:

            cursor = conn.cursor()

            cursor.execute(
                "INSERT INTO users (email) VALUES (?)",
                (email,)
            )

            conn.commit()

        modal_script = build_modal_script(
            "📧",
            "User Registration",
            "Status: <span class='success'>SUCCESS</span>",
            "Secure verification link sent to your inbox."
        )

        return render_template('index.html', modal_script=modal_script, **get_dashboard_stats())

    except sqlite3.IntegrityError:

        modal_script = build_modal_script(
            "⚠️",
            "User Registration",
            "Status: <span class='warning'>ALREADY REGISTERED</span>",
            "Use a different email or generate your password."
        )

        return render_template('index.html', modal_script=modal_script, **get_dashboard_stats())

    except Exception as e:

        modal_script = build_modal_script(
            "❌",
            "Registration Error",
            f"Error: <span class='danger'>{str(e)}</span>",
            "Please try again."
        )

        return render_template('index.html', modal_script=modal_script, **get_dashboard_stats())

# ---------------- GENERATE PASSWORD ----------------

@app.route('/generate-password', methods=['POST'])
def generate_password():

    email = request.form['email']

    try:

        with sqlite3.connect(DB_PATH, timeout=10) as conn:

            cursor = conn.cursor()

            cursor.execute(
                "SELECT * FROM users WHERE email=?",
                (email,)
            )

            user = cursor.fetchone()

            if not user:

                modal_script = build_modal_script(
                    "❌",
                    "Password Generation Failed",
                    "Status: <span class='danger'>EMAIL NOT REGISTERED</span>",
                    "Register your email first and try again."
                )

                return render_template('index.html', modal_script=modal_script, **get_dashboard_stats())

            generated_password = ''.join(
                random.choices(
                    string.ascii_letters + string.digits,
                    k=10
                )
            )

            cursor.execute(
                "UPDATE users SET password=? WHERE email=?",
                (generated_password, email)
            )

            conn.commit()

        msg = Message(
            'Generated Password',
            sender='korivipallibhuvan@gmail.com',
            recipients=[email]
        )

        msg.body = f'Your generated password is: {generated_password}'

        mail.send(msg)

        modal_script = build_modal_script(
            "🔐",
            "Password Generated",
            "A secure password has been generated.",
            "Please check your registered email inbox.",
            "<div class='success-status'>✓ Email Sent Successfully</div>"
        )

        return render_template('index.html', modal_script=modal_script, **get_dashboard_stats())

    except Exception as e:

        modal_script = build_modal_script(
            "❌",
            "Password Generation Error",
            f"Error: <span class='danger'>{str(e)}</span>",
            "Please try again."
        )

        return render_template('index.html', modal_script=modal_script, **get_dashboard_stats())

# ---------------- BLOCK WEBSITE ----------------

@app.route('/block-website', methods=['POST'])
def block_website():

    website = request.form['website']
    password = request.form['password']

    try:

        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()

        cursor.execute(
            "SELECT * FROM users WHERE password=?",
            (password,)
        )

        user = cursor.fetchone()

        conn.close()

        if not user:

            modal_script = build_modal_script(
                "❌",
                "Website Blocking Engine",
                "Status: <span class='danger'>INVALID PASSWORD</span>",
                "Enter the generated password and try again."
            )

            return render_template('index.html', modal_script=modal_script, **get_dashboard_stats())

        add_to_hosts(website)

        # increment blocked sites counter
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()

        cursor.execute("""
        UPDATE stats
        SET blocked_sites = blocked_sites + 1
        WHERE id=1
        """)

        conn.commit()
        conn.close()

        modal_script = build_modal_script(
            "🛡️",
            "Website Blocking Engine",
            f"Domain: {website}",
            "<span class='danger'>SUCCESSFULLY BLOCKED</span>"
        )

        return render_template('index.html', modal_script=modal_script, **get_dashboard_stats())

    except Exception as e:

        modal_script = build_modal_script(
            "❌",
            "Blocking Error",
            f"Error: <span class='danger'>{str(e)}</span>",
            "Please try again."
        )

        return render_template('index.html', modal_script=modal_script, **get_dashboard_stats())

@app.route('/unblock-website', methods=['POST'])
def unblock_website():

    website = request.form['website']
    password = request.form['password']

    try:

        with sqlite3.connect(DB_PATH, timeout=10) as conn:

            cursor = conn.cursor()

            cursor.execute(
                "SELECT * FROM users WHERE password=?",
                (password,)
            )

            user = cursor.fetchone()

            if not user:

                modal_script = build_modal_script(
                    "❌",
                    "Threat Verification",
                    "Status: <span class='danger'>INVALID PASSWORD</span>",
                    "Enter the generated password and try again."
                )

                return render_template('index.html', modal_script=modal_script, **get_dashboard_stats())

        result = check_website_reputation(website)

        if result is None:

            modal_script = build_modal_script(
                "⚠️",
                "Threat Verification",
                "Status: <span class='warning'>VirusTotal API Error</span>",
                "Please try again later."
            )

            return render_template('index.html', modal_script=modal_script, **get_dashboard_stats())

        malicious, suspicious = result

        if malicious > 0:

            modal_script = build_modal_script(
                "⚠️",
                "Threat Verification",
                f"URL: {website}",
                "<span class='danger'>MALICIOUS - STILL BLOCKED</span>"
            )

            return render_template('index.html', modal_script=modal_script, **get_dashboard_stats())

        remove_from_hosts(website)

        modal_script = build_modal_script(
            "🔓",
            "Threat Verification",
            f"URL: {website}",
            "<span class='success'>VERIFIED SAFE & UNBLOCKED</span>"
        )

        return render_template('index.html', modal_script=modal_script, **get_dashboard_stats())

    except Exception as e:

        modal_script = build_modal_script(
            "❌",
            "Unblock Error",
            f"Error: <span class='danger'>{str(e)}</span>",
            "Please try again."
        )

        return render_template('index.html', modal_script=modal_script, **get_dashboard_stats())
# ---------------- AI URL ANALYZER ----------------

@app.route('/url-score', methods=['POST'])
def url_score():

    website = request.form['website']

    score, reasons = calculate_url_score(website)
    risk = get_risk_level(score)

    reason_text = ""
    if reasons:
        reason_text = "<br>".join(f"• {item}" for item in reasons)
    else:
        reason_text = "• No Suspicious Indicators Found"

    # update stats for URL analysis
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    if score >= 80:
        cursor.execute("""
        UPDATE stats
        SET safe_urls = safe_urls + 1
        WHERE id=1
        """)
    else:
        cursor.execute("""
        UPDATE stats
        SET malicious_urls = malicious_urls + 1
        WHERE id=1
        """)

    conn.commit()
    conn.close()

    status_label = "<span class='success'>SAFE ✓</span>"

    if risk == "SUSPICIOUS 🟡":
        status_label = "<span class='warning'>SUSPICIOUS</span>"
    elif risk == "MALICIOUS 🔴":
        status_label = "<span class='danger'>MALICIOUS</span>"

    modal_script = build_modal_script(
        "🤖",
        "AI URL Heuristic Analysis",
        f"URL: {website}",
        f"Trust Score: {score}/100 | Risk: {risk}",
        reason_text
    )

    return render_template('index.html', modal_script=modal_script, **get_dashboard_stats())


# ---------------- RUN ----------------

if __name__ == '__main__':
    app.run(debug=False)