
import sys
import re
import html
import ipaddress
from pathlib import Path
from urllib.parse import urlparse

import streamlit as st

# =========================================================
# 1. ENGINE INITIALIZATION
# =========================================================

BASE_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE_DIR / "src"))
sys.path.insert(0, str(BASE_DIR))

try:
    from predict import predict_url
    from feature_extraction import extract_features
except Exception as e:
    st.error(f"PhishGuard engine initialization failed: {e}")
    st.stop()


# =========================================================
# 2. PAGE CONFIG
# =========================================================

st.set_page_config(
    page_title="PHISHGUARD | Digital Threat Intelligence",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed"
)


# =========================================================
# 3. SESSION STATE
# =========================================================

if "scan_history" not in st.session_state:
    st.session_state.scan_history = []

if "last_result" not in st.session_state:
    st.session_state.last_result = None

if "scan_error" not in st.session_state:
    st.session_state.scan_error = None


# =========================================================
# 4. GLOBAL CSS
# =========================================================

st.html("""
<style>
@import url('https://fonts.googleapis.com/css2?family=DM+Mono:wght@400;500&family=Space+Grotesk:wght@400;500;600;700&family=Inter:wght@400;500;600;700;800&display=swap');

:root {
    --bg: #080a09;
    --panel: #101411;
    --panel2: #141b16;
    --border: #29352d;
    --green: #c1ff54;
    --green-dark: #8cdb31;
    --red: #ff5364;
    --yellow: #ffca66;
    --text: #f2f5f0;
    --muted: #89958c;
}

.stApp {
    background:
        radial-gradient(ellipse at 50% 0%, rgba(156,255,73,.09), transparent 38%),
        radial-gradient(ellipse at 100% 75%, rgba(255,60,80,.025), transparent 30%),
        var(--bg);
    color: var(--text);
    font-family: 'Inter', sans-serif;
}

.stApp:before {
    content: "";
    position: fixed;
    inset: 0;
    pointer-events: none;
    z-index: 0;
    opacity: .12;
    background-image:
        linear-gradient(rgba(193,255,84,.055) 1px, transparent 1px),
        linear-gradient(90deg, rgba(193,255,84,.055) 1px, transparent 1px);
    background-size: 42px 42px;
    mask-image: linear-gradient(to bottom, black, transparent 90%);
}

.stApp:after {
    content: "";
    position: fixed;
    inset: 0;
    pointer-events: none;
    z-index: 10;
    opacity: .025;
    background: repeating-linear-gradient(
        0deg,
        transparent 0px,
        transparent 3px,
        rgba(255,255,255,.2) 4px
    );
}

header[data-testid="stHeader"] {
    background: transparent;
}

#MainMenu, footer {
    visibility: hidden;
}

.block-container {
    max-width: 1200px;
    padding-top: 1.6rem;
    padding-bottom: 4rem;
    position: relative;
    z-index: 1;
}

/* ---------- BRAND ---------- */

.pg-brand {
    display: flex;
    align-items: center;
    gap: 12px;
}

.pg-logo {
    height: 44px;
    width: 44px;
    border: 1px solid var(--green);
    background: rgba(193,255,84,.09);
    color: var(--green);
    display: flex;
    justify-content: center;
    align-items: center;
    font-size: 26px;
    font-family: 'Space Grotesk', sans-serif;
    font-weight: 700;
    transform: rotate(45deg);
    border-radius: 10px;
    box-shadow: 0 0 22px rgba(193,255,84,.13);
}

.pg-logo span {
    transform: rotate(-45deg);
}

.pg-brand-name {
    font-family: 'Space Grotesk', sans-serif;
    font-weight: 700;
    font-size: 22px;
    letter-spacing: -.8px;
    color: white;
}

.pg-brand-name span {
    color: var(--green);
}

.pg-brand-sub {
    font-family: 'DM Mono', monospace;
    font-size: 9px;
    letter-spacing: 2px;
    color: #758278;
    margin-top: 2px;
}

/* ---------- SYSTEM STATUS ---------- */

.pg-status {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    padding: 9px 13px;
    border: 1px solid #34452e;
    background: rgba(193,255,84,.045);
    border-radius: 30px;
    font-family: 'DM Mono', monospace;
    font-size: 10px;
    color: var(--green);
    letter-spacing: 1px;
}

.pg-status-dot {
    width: 7px;
    height: 7px;
    background: var(--green);
    border-radius: 50%;
    box-shadow: 0 0 10px var(--green);
    animation: pgPulse 1.7s infinite;
}

@keyframes pgPulse {
    0%, 100% { opacity: 1; }
    50% { opacity: .35; }
}

/* ---------- HERO ---------- */

.pg-hero {
    position: relative;
    text-align: center;
    padding: 78px 10px 45px;
}

.pg-hero-tag {
    display: inline-flex;
    gap: 9px;
    align-items: center;
    border: 1px solid #394b32;
    background: rgba(193,255,84,.045);
    color: var(--green);
    padding: 9px 15px;
    border-radius: 30px;
    font-family: 'DM Mono', monospace;
    font-size: 10px;
    letter-spacing: 2px;
    margin-bottom: 25px;
}

.pg-hero h1 {
    font-family: 'Space Grotesk', sans-serif;
    font-size: clamp(45px, 7vw, 78px);
    line-height: 1.02;
    letter-spacing: -4px;
    color: #f4f7f2;
    font-weight: 700;
    margin: 0;
}

.pg-hero h1 span {
    color: var(--green);
    text-shadow: 0 0 35px rgba(193,255,84,.22);
}

.pg-hero p {
    color: #929d94;
    font-size: 14px;
    line-height: 1.8;
    max-width: 560px;
    margin: 22px auto 0;
}

/* ---------- DECORATIVE TERMINAL LINE ---------- */

.pg-terminal-line {
    display: flex;
    justify-content: center;
    align-items: center;
    gap: 10px;
    font-family: 'DM Mono', monospace;
    color: #758176;
    font-size: 9px;
    letter-spacing: 1.5px;
    margin: 0 auto 17px;
}

.pg-terminal-line:before,
.pg-terminal-line:after {
    content: "";
    width: 40px;
    height: 1px;
    background: #3b4b3b;
}

/* ---------- SCANNER ---------- */

.pg-scanner {
    position: relative;
    overflow: hidden;
    background:
        linear-gradient(115deg, rgba(193,255,84,.055), transparent 50%),
        #101611;
    border: 1px solid #3b5038;
    border-radius: 19px;
    padding: 27px;
    box-shadow:
        0 15px 60px rgba(0,0,0,.25),
        0 0 30px rgba(193,255,84,.035);
}

.pg-scanner:before {
    content: "";
    position: absolute;
    top: 0;
    left: 30px;
    width: 110px;
    height: 2px;
    background: var(--green);
    box-shadow: 0 0 15px var(--green);
}

.pg-scanner:after {
    content: "PG / 01";
    position: absolute;
    right: 23px;
    top: 22px;
    font-family: 'DM Mono', monospace;
    color: #61705f;
    font-size: 10px;
    letter-spacing: 1px;
}

.pg-kicker {
    font-family: 'DM Mono', monospace;
    color: var(--green);
    font-size: 10px;
    letter-spacing: 2px;
}

.pg-scanner-title {
    font-family: 'Space Grotesk', sans-serif;
    font-size: 23px;
    font-weight: 700;
    color: white;
    margin-top: 12px;
}

.pg-scanner-desc {
    font-size: 12px;
    line-height: 1.7;
    color: #929e94;
    margin-top: 7px;
}

.pg-input-label {
    color: #aab5ab;
    font-family: 'DM Mono', monospace;
    font-size: 10px;
    letter-spacing: 1.5px;
    margin: 23px 0 8px;
}

/* ---------- INPUT ---------- */

.stTextInput input {
    background: #080c09 !important;
    border: 1px solid #40533f !important;
    border-radius: 10px !important;
    color: #eaffdf !important;
    -webkit-text-fill-color: #eaffdf !important;
    min-height: 55px !important;
    padding-left: 15px !important;
    font-family: 'DM Mono', monospace !important;
    font-size: 13px !important;
}

.stTextInput input::placeholder {
    color: #69766c !important;
    -webkit-text-fill-color: #69766c !important;
}

.stTextInput input:focus {
    border-color: var(--green) !important;
    box-shadow: 0 0 0 1px var(--green), 0 0 22px rgba(193,255,84,.09) !important;
}

/* ---------- MAIN SCAN BUTTON ---------- */

div[data-testid="stFormSubmitButton"] {
    margin-top: 5px;
}

div[data-testid="stFormSubmitButton"] button {
    width: 100% !important;
    min-height: 57px !important;
    background: linear-gradient(110deg, #d0ff83, #a9ed43) !important;
    border: 1px solid #d7ff9c !important;
    border-radius: 10px !important;
    box-shadow: 0 0 25px rgba(193,255,84,.18) !important;
    transition: all .2s ease !important;
    opacity: 1 !important;
}

div[data-testid="stFormSubmitButton"] button:hover {
    background: #dcffab !important;
    box-shadow: 0 0 35px rgba(193,255,84,.32) !important;
    transform: translateY(-2px);
}

div[data-testid="stFormSubmitButton"] button,
div[data-testid="stFormSubmitButton"] button p,
div[data-testid="stFormSubmitButton"] button span,
div[data-testid="stFormSubmitButton"] button div {
    color: #081006 !important;
    -webkit-text-fill-color: #081006 !important;
    font-family: 'DM Mono', monospace !important;
    font-size: 13px !important;
    font-weight: 900 !important;
    letter-spacing: 1.4px !important;
    visibility: visible !important;
    opacity: 1 !important;
}

/* ---------- SECTION HEADINGS ---------- */

.pg-section {
    margin-top: 34px;
    margin-bottom: 17px;
}

.pg-section-kicker {
    font-family: 'DM Mono', monospace;
    font-size: 10px;
    letter-spacing: 2px;
    color: var(--green);
}

.pg-section-title {
    font-family: 'Space Grotesk', sans-serif;
    font-size: 23px;
    font-weight: 700;
    color: white;
    margin-top: 7px;
}

.pg-section-desc {
    font-size: 12px;
    line-height: 1.7;
    color: #89958c;
    margin-top: 5px;
}

/* ---------- RESULT ---------- */

.pg-result {
    background: linear-gradient(140deg, #141b15, #0e130f);
    border: 1px solid #334334;
    border-radius: 17px;
    padding: 24px;
    height: 100%;
}

.pg-result-title {
    font-family: 'Space Grotesk', sans-serif;
    font-size: 25px;
    font-weight: 700;
    color: white;
    line-height: 1.3;
    margin-top: 17px;
}

.pg-result-desc {
    font-size: 12px;
    color: #9aa69c;
    line-height: 1.8;
    margin-top: 10px;
}

.pg-badge {
    display: inline-block;
    border-radius: 5px;
    padding: 8px 11px;
    font-family: 'DM Mono', monospace;
    font-size: 9px;
    letter-spacing: 1px;
    font-weight: 700;
}

.pg-danger {
    color: #ff8d99;
    background: rgba(255,83,100,.10);
    border: 1px solid rgba(255,83,100,.35);
}

.pg-safe {
    color: var(--green);
    background: rgba(193,255,84,.08);
    border: 1px solid rgba(193,255,84,.3);
}

.pg-url-label {
    font-family: 'DM Mono', monospace;
    font-size: 9px;
    letter-spacing: 1.5px;
    color: #728075;
    margin-top: 23px;
}

.pg-url {
    color: var(--green);
    font-family: 'DM Mono', monospace;
    font-size: 12px;
    line-height: 1.7;
    overflow-wrap: anywhere;
    margin-top: 8px;
}

/* ---------- RADAR ---------- */

.pg-radar-card {
    background: #0e140f;
    border: 1px solid #334334;
    border-radius: 17px;
    padding: 21px;
    height: 100%;
    text-align: center;
}

.pg-radar {
    height: 175px;
    width: 175px;
    border-radius: 50%;
    margin: 21px auto 13px;
    display: flex;
    align-items: center;
    justify-content: center;
    background: conic-gradient(
        var(--radar-color) var(--radar-value),
        #273229 0
    );
    position: relative;
    box-shadow: 0 0 35px rgba(193,255,84,.07);
}

.pg-radar:before {
    content: "";
    position: absolute;
    height: 148px;
    width: 148px;
    border-radius: 50%;
    background: #0e140f;
    border: 1px solid #2b392e;
}

.pg-radar-content {
    z-index: 1;
    position: relative;
}

.pg-radar-number {
    font-family: 'Space Grotesk', sans-serif;
    font-size: 32px;
    font-weight: 700;
    color: white;
}

.pg-radar-caption {
    font-family: 'DM Mono', monospace;
    font-size: 9px;
    color: #8d998f;
    letter-spacing: 1px;
}

.pg-radar-status {
    font-family: 'DM Mono', monospace;
    font-size: 10px;
    letter-spacing: 1.5px;
}

/* ---------- METRICS ---------- */

.pg-metric {
    background: #101711;
    border: 1px solid #2c3a30;
    border-radius: 12px;
    padding: 18px;
    min-height: 110px;
}

.pg-metric-label {
    color: #89958c;
    font-size: 10px;
    letter-spacing: 1px;
    text-transform: uppercase;
}

.pg-metric-value {
    font-family: 'Space Grotesk', sans-serif;
    font-size: 28px;
    font-weight: 700;
    margin-top: 8px;
}

.pg-metric-note {
    color: #77847a;
    font-size: 10px;
    margin-top: 4px;
}

/* ---------- SIGNALS ---------- */

.pg-signal {
    background: #0e140f;
    border: 1px solid #2c3b30;
    border-radius: 12px;
    padding: 15px;
    min-height: 145px;
    height: 100%;
}

.pg-signal-icon {
    font-size: 19px;
    color: var(--green);
    margin-bottom: 10px;
}

.pg-signal-title {
    font-size: 12px;
    font-weight: 700;
    color: #edf3ed;
}

.pg-signal-desc {
    font-size: 10px;
    line-height: 1.6;
    color: #8c998f;
    margin-top: 7px;
}

.pg-signal-status {
    font-family: 'DM Mono', monospace;
    font-size: 9px;
    letter-spacing: .5px;
    margin-top: 11px;
}

.pg-good { color: var(--green); }
.pg-warn { color: var(--yellow); }
.pg-bad { color: var(--red); }

/* ---------- HISTORY ---------- */

.pg-history-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    border-bottom: 1px solid #29352d;
    padding: 14px 5px;
}

.pg-history-url {
    font-family: 'DM Mono', monospace;
    font-size: 11px;
    color: #dbe4dc;
    overflow-wrap: anywhere;
}

.pg-history-status {
    font-family: 'DM Mono', monospace;
    font-size: 9px;
    white-space: nowrap;
}

/* ---------- INFO ---------- */

.pg-info {
    background: #101711;
    border: 1px solid #2b3a2f;
    border-radius: 13px;
    padding: 18px;
    color: #9ba79d;
    font-size: 11px;
    line-height: 1.8;
}

.pg-info strong {
    color: var(--green);
}

/* ---------- EXPANDERS ---------- */

div[data-testid="stExpander"] {
    background: #101711;
    border: 1px solid #2b3a2f;
    border-radius: 11px;
}

div[data-testid="stExpander"] summary {
    color: #edf3ed !important;
}

/* ---------- SECONDARY BUTTONS ---------- */

.stButton button {
    background: #131b15 !important;
    color: var(--green) !important;
    border: 1px solid #40543b !important;
    border-radius: 9px !important;
    font-family: 'DM Mono', monospace !important;
    font-size: 10px !important;
    font-weight: 700 !important;
}

.stButton button:hover {
    border-color: var(--green) !important;
    background: #1b281b !important;
}

/* ---------- DIVIDERS ---------- */

hr {
    border-color: #29352d !important;
}

/* ---------- FOOTER ---------- */

.pg-footer {
    text-align: center;
    color: #68766b;
    font-family: 'DM Mono', monospace;
    font-size: 9px;
    line-height: 2;
    padding-top: 35px;
    letter-spacing: 1px;
}

.pg-footer strong {
    font-family: 'Space Grotesk', sans-serif;
    color: var(--green);
    font-size: 18px;
}

/* ---------- RESPONSIVE ---------- */

@media (max-width: 768px) {
    .block-container {
        padding: 1rem 1rem 3rem;
    }

    .pg-hero {
        padding: 48px 5px 30px;
    }

    .pg-hero h1 {
        letter-spacing: -2px;
    }

    .pg-scanner {
        padding: 19px;
    }

    .pg-result {
        padding: 19px;
    }

    .pg-section-title {
        font-size: 21px;
    }
}

@media (max-width: 480px) {
    .pg-brand-name {
        font-size: 18px;
    }

    .pg-logo {
        height: 37px;
        width: 37px;
    }

    .pg-brand-sub {
        font-size: 7px;
    }

    .pg-status {
        font-size: 8px;
        padding: 7px 8px;
    }

    .pg-hero h1 {
        font-size: 43px;
        letter-spacing: -2px;
    }

    .pg-hero p {
        font-size: 12px;
    }

    .pg-radar {
        width: 155px;
        height: 155px;
    }

    .pg-radar:before {
        width: 130px;
        height: 130px;
    }

    .pg-metric-value {
        font-size: 24px;
    }
}
</style>
""")


# =========================================================
# 5. HELPER FUNCTIONS
# =========================================================

def normalize_url(url):
    url = url.strip()

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    return url


def validate_url(url):
    if not url or any(char.isspace() for char in url):
        return False

    normalized = normalize_url(url)

    try:
        parsed = urlparse(normalized)

        if parsed.scheme not in ("http", "https"):
            return False

        if not parsed.hostname:
            return False

        if parsed.username or parsed.password:
            return False

        host = parsed.hostname

        try:
            ipaddress.ip_address(host)
            return True
        except ValueError:
            pass

        if len(host) > 253:
            return False

        labels = host.rstrip(".").split(".")

        if len(labels) < 2:
            return False

        for label in labels:
            if (
                not label
                or len(label) > 63
                or label.startswith("-")
                or label.endswith("-")
                or not re.fullmatch(r"[a-zA-Z0-9-]+", label)
            ):
                return False

        return True

    except Exception:
        return False


def get_risk_label(probability):
    if probability >= 80:
        return "CRITICAL", "#ff5364"
    elif probability >= 60:
        return "HIGH", "#ff895f"
    elif probability >= 35:
        return "MODERATE", "#ffca66"
    return "LOW", "#c1ff54"


def build_signals(features):
    return [
        {
            "icon": "◈",
            "title": "IP-based domain",
            "detail": (
                "IP address used as hostname."
                if features.get("IsDomainIP", 0)
                else "No IP-based hostname detected."
            ),
            "status": (
                "FLAGGED" if features.get("IsDomainIP", 0)
                else "NO FLAG"
            ),
            "class": (
                "pg-bad" if features.get("IsDomainIP", 0)
                else "pg-good"
            )
        },
        {
            "icon": "⌁",
            "title": "URL obfuscation",
            "detail": (
                "Percent-encoded characters detected."
                if features.get("HasObfuscation", 0)
                else "No percent-encoding detected."
            ),
            "status": (
                "REVIEW" if features.get("HasObfuscation", 0)
                else "NO FLAG"
            ),
            "class": (
                "pg-warn" if features.get("HasObfuscation", 0)
                else "pg-good"
            )
        },
        {
            "icon": "⛨",
            "title": "HTTPS indicator",
            "detail": (
                "HTTPS is present; it does not prove trust."
                if features.get("IsHTTPS", 0)
                else "HTTPS was not detected."
            ),
            "status": (
                "PRESENT" if features.get("IsHTTPS", 0)
                else "NOT PRESENT"
            ),
            "class": (
                "pg-good" if features.get("IsHTTPS", 0)
                else "pg-warn"
            )
        },
        {
            "icon": "↔",
            "title": "URL length",
            "detail": (
                f'{features.get("URLLength", 0)} characters detected.'
            ),
            "status": (
                "LONG" if features.get("URLLength", 0) > 75
                else "NORMAL"
            ),
            "class": (
                "pg-warn" if features.get("URLLength", 0) > 75
                else "pg-good"
            )
        },
        {
            "icon": "⌘",
            "title": "Subdomain structure",
            "detail": (
                f'{features.get("NoOfSubDomain", 0)} subdomain level(s) detected.'
            ),
            "status": (
                "REVIEW" if features.get("NoOfSubDomain", 0) > 3
                else "NORMAL"
            ),
            "class": (
                "pg-warn" if features.get("NoOfSubDomain", 0) > 3
                else "pg-good"
            )
        }
    ]


# =========================================================
# 6. HEADER
# =========================================================

left, right = st.columns([3, 1])

with left:
    st.html("""
    <div class="pg-brand">
        <div class="pg-logo"><span>⌁</span></div>
        <div>
            <div class="pg-brand-name">PHISH<span>GUARD</span></div>
            <div class="pg-brand-sub">DIGITAL THREAT INTELLIGENCE</div>
        </div>
    </div>
    """)

with right:
    st.html("""
    <div style="text-align:right;padding-top:5px">
        <span class="pg-status">
            <span class="pg-status-dot"></span>
            SYSTEM ONLINE
        </span>
    </div>
    """)


# =========================================================
# 7. HERO
# =========================================================

st.html("""
<div class="pg-hero">
    <div class="pg-hero-tag">
        ◈ &nbsp; INTELLIGENT THREAT DETECTION
    </div>

    <h1>
        DON'T TRUST.<br>
        <span>VERIFY FIRST.</span>
    </h1>

    <p>
        Every link deserves a second look.
        Analyze suspicious URLs with machine learning
        before making your next digital move.
    </p>
</div>

<div class="pg-terminal-line">
    SECURE YOUR DIGITAL SPACE
</div>
""")


# =========================================================
# 8. SCANNER
# =========================================================

st.html("""
<div class="pg-scanner">
    <div class="pg-kicker">01 / THREAT ANALYSIS TERMINAL</div>
    <div class="pg-scanner-title">Enter target URL</div>
    <div class="pg-scanner-desc">
        Submit a website address for structural phishing analysis.
        PhishGuard will inspect its URL patterns.
    </div>
    <div class="pg-input-label">TARGET ADDRESS / URL</div>
</div>
""")

with st.form("phishguard_scan_form", clear_on_submit=False):

    url_input = st.text_input(
        "Website URL",
        placeholder="https://example.com",
        label_visibility="collapsed"
    )

    submitted = st.form_submit_button(
        "⌁   EXECUTE SCAN   →",
        use_container_width=True
    )


# =========================================================
# 9. EXECUTE SCAN
# =========================================================

if submitted:

    st.session_state.scan_error = None

    if not validate_url(url_input):
        st.session_state.scan_error = (
            "Invalid URL. Enter a valid address such as https://example.com"
        )

    else:
        try:
            with st.spinner("INITIALIZING SECURITY ANALYSIS..."):

                clean_url = normalize_url(url_input)

                prediction = predict_url(clean_url)
                features = extract_features(clean_url)

                result = {
                    "url": clean_url,
                    "prediction": prediction["result"],
                    "phishing_probability": float(
                        prediction["phishing_probability"]
                    ),
                    "legitimate_probability": float(
                        prediction["legitimate_probability"]
                    ),
                    "features": features
                }

                st.session_state.last_result = result

                st.session_state.scan_history.insert(0, {
                    "url": clean_url,
                    "prediction": result["prediction"],
                    "probability": result["phishing_probability"]
                })

                st.session_state.scan_history = (
                    st.session_state.scan_history[:10]
                )

        except Exception as e:
            st.session_state.scan_error = f"Analysis failed: {e}"


if st.session_state.scan_error:
    st.error(st.session_state.scan_error)


# =========================================================
# 10. RESULT REPORT
# =========================================================

result = st.session_state.last_result

if result:

    phishing = result["phishing_probability"]
    legitimate = result["legitimate_probability"]

    is_phishing = result["prediction"] == "PHISHING"

    risk_name, risk_color = get_risk_label(phishing)
    escaped_url = html.escape(result["url"])

    st.divider()

    st.html("""
    <div class="pg-section">
        <div class="pg-section-kicker">02 / ANALYSIS COMPLETE</div>
        <div class="pg-section-title">Security intelligence report</div>
        <div class="pg-section-desc">
            Your URL analysis results are ready.
        </div>
    </div>
    """)

    result_col, radar_col = st.columns([1.5, 1])

    if is_phishing:
        result_title = "Potential phishing detected"
        result_description = (
            "The model identified URL patterns associated with phishing. "
            "Avoid entering passwords, payment information, or personal data."
        )
        badge_class = "pg-danger"
        badge_text = "SUSPICIOUS URL"
    else:
        result_title = "No strong phishing signals detected"
        result_description = (
            "The model classified this URL as legitimate based on structural "
            "patterns. This does not guarantee that the website is safe."
        )
        badge_class = "pg-safe"
        badge_text = "MODEL CLASSIFICATION: LEGITIMATE"

    with result_col:
        st.html(f"""
        <div class="pg-result">
            <span class="pg-badge {badge_class}">
                {badge_text}
            </span>

            <div class="pg-result-title">
                {result_title}
            </div>

            <div class="pg-result-desc">
                {result_description}
            </div>

            <div class="pg-url-label">ANALYZED TARGET</div>
            <div class="pg-url">{escaped_url}</div>
        </div>
        """)

    with radar_col:
        st.html(f"""
        <div class="pg-radar-card">
            <div class="pg-kicker">PHISHING RISK RADAR</div>

            <div class="pg-radar"
                style="--radar-value:{phishing}%;
                       --radar-color:{risk_color}">
                <div class="pg-radar-content">
                    <div class="pg-radar-number">
                        {phishing:.2f}%
                    </div>
                    <div class="pg-radar-caption">
                        MODEL OUTPUT
                    </div>
                </div>
            </div>

            <div class="pg-radar-status" style="color:{risk_color}">
                {risk_name} MODEL INDICATOR
            </div>
        </div>
        """)

    # Probability cards

    st.html("<div style='height:15px'></div>")

    m1, m2 = st.columns(2)

    with m1:
        st.html(f"""
        <div class="pg-metric">
            <div class="pg-metric-label">Phishing probability</div>
            <div class="pg-metric-value" style="color:#ff6878">
                {phishing:.2f}%
            </div>
            <div class="pg-metric-note">
                Model-estimated phishing class probability
            </div>
        </div>
        """)

    with m2:
        st.html(f"""
        <div class="pg-metric">
            <div class="pg-metric-label">Legitimate probability</div>
            <div class="pg-metric-value" style="color:#c1ff54">
                {legitimate:.2f}%
            </div>
            <div class="pg-metric-note">
                Model-estimated legitimate class probability
            </div>
        </div>
        """)

    # =====================================================
    # 11. URL INTELLIGENCE
    # =====================================================

    st.divider()

    st.html("""
    <div class="pg-section">
        <div class="pg-section-kicker">03 / URL INTELLIGENCE</div>
        <div class="pg-section-title">Threat signal inspection</div>
        <div class="pg-section-desc">
            Structural indicators extracted from the submitted URL.
            These signals are not independent proof of malicious activity.
        </div>
    </div>
    """)

    signals = build_signals(result["features"])
    signal_cols = st.columns(5)

    for index, signal in enumerate(signals):
        with signal_cols[index]:
            st.html(f"""
            <div class="pg-signal">
                <div class="pg-signal-icon">{signal["icon"]}</div>
                <div class="pg-signal-title">{signal["title"]}</div>
                <div class="pg-signal-desc">{signal["detail"]}</div>
                <div class="pg-signal-status {signal["class"]}">
                    {signal["status"]}
                </div>
            </div>
            """)

    # =====================================================
    # 12. ADVANCED ANALYSIS
    # =====================================================

    st.divider()

    st.html("""
    <div class="pg-section">
        <div class="pg-section-kicker">04 / ADVANCED INTELLIGENCE</div>
        <div class="pg-section-title">Inside the detection engine</div>
        <div class="pg-section-desc">
            Technical evidence and explainability for advanced users.
        </div>
    </div>
    """)

    with st.expander("⌁  SHAP Explainability Analysis"):

        try:
            from explain import explain_prediction

            with st.spinner("GENERATING FEATURE EXPLANATION..."):
                impact = explain_prediction(result["url"])

            st.write(
                "SHAP estimates how individual extracted features "
                "influenced the model's phishing-class output."
            )

            st.caption(
                "Positive impact pushes the output toward the phishing "
                "class; negative impact pushes it away."
            )

            st.markdown(
    impact.head(15).to_html(index=False, border=0),
    unsafe_allow_html=True
)

            st.markdown("**Top feature contributions**")

            chart_data = (
                impact.head(10)
                .set_index("Feature")[["SHAP Impact"]]
            )

            max_impact = max(chart_data["SHAP Impact"].abs().max(), 1e-12)

            for feature, value in chart_data["SHAP Impact"].items():
                direction = "Toward phishing" if value > 0 else "Away from phishing"
                st.write(f"**{feature}** — {float(value):+.5f} ({direction})")
                st.progress(float(abs(value) / max_impact))

        except Exception as e:
            st.warning(f"SHAP analysis unavailable: {e}")

    
    with st.expander("▦  Extracted Feature Matrix"):

        feature_data = result["features"]

        st.caption(
            f"All {len(feature_data)} structural features extracted "
            "from the submitted URL."
        )

        feature_rows = [
            {"Feature Name": name, "Extracted Value": value}
            for name, value in feature_data.items()
        ]

        import pandas as pd
        feature_df = pd.DataFrame(feature_rows)

        st.markdown(
            feature_df.to_html(index=False, border=0),
            unsafe_allow_html=True
        )

    with st.expander("◈  Detection Engine Information"):

        st.markdown("""
        | Component | Configuration |
        |---|---|
        | Detection model | Random Forest Classifier |
        | Input | URL-derived structural features |
        | Feature count | 18 |
        | Explainability | SHAP |
        | Output | Phishing / Legitimate |
        """)

        st.markdown("""
        **Current technical limitations**

        - The engine does not visit the submitted website.
        - It does not inspect webpage HTML or JavaScript.
        - It does not query live threat-intelligence databases.
        - It does not verify SSL certificates or domain ownership.
        - Model probabilities are not calibrated real-world risk scores.
        """)

    # =====================================================
    # 13. SCAN HISTORY
    # =====================================================

    st.divider()

    st.html("""
    <div class="pg-section">
        <div class="pg-section-kicker">05 / ACTIVITY LOG</div>
        <div class="pg-section-title">Recent scan history</div>
        <div class="pg-section-desc">
            Your latest analysis activity in this session.
        </div>
    </div>
    """)

    if st.session_state.scan_history:

        for item in st.session_state.scan_history:

            color = (
                "#ff6878"
                if item["prediction"] == "PHISHING"
                else "#c1ff54"
            )

            safe_history_url = html.escape(item["url"])

            st.html(f"""
            <div class="pg-history-row">
                <div class="pg-history-url">
                    {safe_history_url}
                </div>
                <div class="pg-history-status" style="color:{color}">
                    {item["prediction"]}
                </div>
            </div>
            """)

        if st.button("CLEAR SESSION HISTORY"):
            st.session_state.scan_history = []
            st.rerun()

    else:
        st.info("No scan history available.")


# =========================================================
# 14. EMPTY STATE
# =========================================================

else:

    st.html("""
    <div class="pg-info" style="margin-top:20px">
        <strong>◈ SYSTEM READY</strong><br>
        Detection engine is waiting for a target URL.
        Enter a website address above to begin structural analysis.
        <br><br>
        <span style="font-family:'DM Mono',monospace;color:#748176">
            WAITING FOR INPUT...
        </span>
    </div>
    """)


# =========================================================
# 15. ABOUT PHISHGUARD
# =========================================================

st.divider()

st.html("""
<div class="pg-section">
    <div class="pg-section-kicker">06 / ABOUT THE SYSTEM</div>
    <div class="pg-section-title">Security meets intelligence.</div>
    <div class="pg-section-desc">
        Making URL threat analysis easier to understand.
    </div>
</div>
""")

a, b, c = st.columns(3)

with a:
    st.html("""
    <div class="pg-signal">
        <div class="pg-signal-icon">◈</div>
        <div class="pg-signal-title">Machine learning</div>
        <div class="pg-signal-desc">
            Random Forest-based classification of structural
            URL characteristics.
        </div>
    </div>
    """)

with b:
    st.html("""
    <div class="pg-signal">
        <div class="pg-signal-icon">⌁</div>
        <div class="pg-signal-title">Explainable AI</div>
        <div class="pg-signal-desc">
            SHAP feature analysis helps explore why the model
            produced its output.
        </div>
    </div>
    """)

with c:
    st.html("""
    <div class="pg-signal">
        <div class="pg-signal-icon">⛨</div>
        <div class="pg-signal-title">Security awareness</div>
        <div class="pg-signal-desc">
            Clear risk communication to support safer decisions
            before clicking.
        </div>
    </div>
    """)


# =========================================================
# 16. SECURITY NOTICE
# =========================================================

st.html("""
<div class="pg-info" style="margin-top:20px">
    <strong style="color:#ffca66">IMPORTANT SECURITY NOTICE</strong><br>
    PhishGuard is an assistive URL-analysis tool, not a guarantee
    of website safety. A legitimate classification does not prove
    that a website is trustworthy.
    Never submit passwords, payment details, or sensitive information
    to suspicious websites.
    <br><br>
    Submitted URLs are analyzed as text by the current detection
    pipeline; the application does not visit the target website.
    Scan history is session-based and is not permanently stored.
</div>
""")


# =========================================================
# 17. FOOTER
# =========================================================

st.html("""
<div class="pg-footer">
    <strong>PHISHGUARD</strong><br>
    DIGITAL THREAT INTELLIGENCE<br>
    ANALYZE. UNDERSTAND. STAY ALERT.<br><br>
    BUILT WITH MACHINE LEARNING & EXPLAINABLE AI
</div>
""")
