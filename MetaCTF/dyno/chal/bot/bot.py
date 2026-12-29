#!/usr/bin/env python3

# script should visit a page w/the flag as a cookie, might have to periodically reload it for XSS to trigger
import logging
import os
import requests
from flask import Flask, request, make_response
from selenium import webdriver
from selenium.webdriver.chrome.service import Service
from urllib.parse import urlparse
from urllib3.exceptions import InsecureRequestWarning

app = Flask(__name__)

CHALLENGE_DOMAIN = os.getenv("CHALLENGE_DOMAIN")

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
logger = logging.getLogger("bot")
requests.packages.urllib3.disable_warnings(category=InsecureRequestWarning)


def chrome_init():
    """Create Chrome options for a locked-down, headless bot browser."""
    # https://github.com/GoogleChrome/chrome-launcher/blob/main/docs/chrome-flags-for-tools.md
    chrome_options = webdriver.ChromeOptions()
    chrome_options.binary_location = os.getenv("CHROME_BIN", "/usr/bin/chromium")
    chrome_options.add_argument("--disable-client-side-phishing-detection")
    chrome_options.add_argument("--disable-component-extensions-with-background-pages")
    chrome_options.add_argument("--disable-default-apps")
    chrome_options.add_argument("--disable-extensions")
    chrome_options.add_argument("--disable-features=InterestFeedContentSuggestions")
    chrome_options.add_argument("--disable-features=Translate")
    chrome_options.add_argument("--hide-scrollbars")
    chrome_options.add_argument("--mute-audio")
    chrome_options.add_argument("--no-default-browser-check")
    chrome_options.add_argument("--no-first-run")
    chrome_options.add_argument("--ash-no-nudges")
    chrome_options.add_argument("--disable-search-engine-choice-screen")
    chrome_options.add_argument("--propagate-iph-for-testing")
    chrome_options.add_argument("--aggressive-cache-discard")
    chrome_options.add_argument("--allow-running-insecure-content")
    chrome_options.add_argument("--autoplay-policy=user-gesture-required")
    chrome_options.add_argument("--deny-permission-prompts")
    chrome_options.add_argument("--disable-external-intent-requests")
    chrome_options.add_argument("--disable-notifications")
    chrome_options.add_argument("--block-new-web-contents")
    chrome_options.add_argument("--disable-prompt-on-repost")
    chrome_options.add_argument("--enable-automation")
    chrome_options.add_argument("--enable-logging=stderr")
    chrome_options.add_argument("--log-level=2")
    chrome_options.add_argument("--disable-features=MediaRouter")
    chrome_options.add_argument("--disable-background-networking")
    chrome_options.add_argument("--disable-domain-reliability")
    chrome_options.add_argument("--disable-sync")
    chrome_options.add_argument("--metrics-recording-only")
    chrome_options.add_argument("--no-pings")
    chrome_options.add_argument("--allow-pre-commit-input")
    chrome_options.add_argument("--in-process-gpu")
    chrome_options.add_argument("--headless")
    chrome_options.add_argument("--disable-dev-shm-usage")
    chrome_options.add_argument("--no-sandbox")
    chrome_options.add_argument("--disable-setuid-sandbox")
    chrome_options.add_argument("--ignore-certificate-errors")

    return chrome_options


def is_allowed_url(url):
    """Validate the URL scheme and host; restrict to challenge domain when set."""
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        logger.warning("Rejected URL (bad scheme): %s", url)
        return False
    hostname = parsed.hostname
    if not hostname:
        logger.warning("Rejected URL (no hostname): %s", url)
        return False
    if not CHALLENGE_DOMAIN:
        logger.info("No CHALLENGE_DOMAIN set; allowing URL: %s", url)
        return True
    allowed = CHALLENGE_DOMAIN.lstrip(".").lower()
    hostname = hostname.lower()
    allowed_match = hostname == allowed or hostname.endswith(f".{allowed}")
    if not allowed_match:
        logger.warning("Rejected URL (host mismatch): %s", url)
    return allowed_match


@app.route("/", methods=["GET"])
def index():
    """Render a simple UI for submitting URLs to the bot."""
    return f"""
    <!doctype html>
    <html lang="en">
      <head>
        <meta charset="utf-8">
        <title>Bot URL Submitter</title>
        <style>
          :root {{
            --bg: linear-gradient(135deg, #0e1117 0%, #182133 50%, #0e1117 100%);
            --card: #111827;
            --text: #e5e7eb;
            --muted: #9ca3af;
            --accent: #22c55e;
            --accent-strong: #16a34a;
          }}
          * {{ box-sizing: border-box; }}
          body {{
            margin: 0;
            min-height: 100vh;
            font-family: "Space Grotesk", "Inter", "Segoe UI", system-ui, -apple-system, sans-serif;
            background: var(--bg);
            color: var(--text);
            display: flex;
            align-items: center;
            justify-content: center;
            padding: 32px 16px;
          }}
          .shell {{
            width: 100%;
            max-width: 520px;
          }}
          .card {{
            background: var(--card);
            border: 1px solid rgba(255, 255, 255, 0.06);
            border-radius: 18px;
            padding: 28px;
            box-shadow: 0 10px 50px rgba(0, 0, 0, 0.5);
          }}
          h1 {{
            margin: 0 0 8px;
            font-size: 26px;
            letter-spacing: 0.4px;
          }}
          p {{
            margin: 0 0 20px;
            color: var(--muted);
            line-height: 1.5;
          }}
          form {{
            display: flex;
            gap: 10px;
          }}
          input[type=url] {{
            flex: 1;
            padding: 14px 16px;
            border-radius: 12px;
            border: 1px solid rgba(255, 255, 255, 0.08);
            background: rgba(255, 255, 255, 0.04);
            color: var(--text);
            font-size: 15px;
            outline: none;
            transition: border-color 0.2s, box-shadow 0.2s, background 0.2s;
          }}
          input[type=url]:focus {{
            border-color: rgba(34, 197, 94, 0.8);
            box-shadow: 0 0 0 4px rgba(34, 197, 94, 0.15);
            background: rgba(255, 255, 255, 0.07);
          }}
          button {{
            padding: 14px 18px;
            border-radius: 12px;
            border: none;
            background: linear-gradient(120deg, var(--accent), var(--accent-strong));
            color: #0b0f16;
            font-weight: 700;
            font-size: 15px;
            cursor: pointer;
            transition: transform 0.08s ease, box-shadow 0.2s ease;
            box-shadow: 0 12px 30px rgba(34, 197, 94, 0.25);
          }}
          button:hover {{ transform: translateY(-1px); }}
          button:active {{ transform: translateY(0); box-shadow: 0 8px 18px rgba(34, 197, 94, 0.18); }}
        </style>
      </head>
      <body>
        <div class="shell">
          <div class="card">
            <h1>Bot Visit</h1>
            <form action="/visit" method="POST">
              <input type="url" name="url" placeholder="https://challenge-domain.com/profile.php?id=123" required>
              <button type="submit">Visit</button>
            </form>
          </div>
        </div>
      </body>
    </html>
    """


@app.route("/visit", methods=["POST"])
def visit_page():
    """Visit a supplied URL after setting the flag cookie for its host."""
    # Initialize Selenium WebDriver
    chromedriver_path = os.getenv("CHROMEDRIVER", "/usr/bin/chromedriver")
    service = Service(executable_path=chromedriver_path)
    client = webdriver.Chrome(service=service, options=chrome_init())
    client.set_page_load_timeout(15)
    client.set_script_timeout(15)
    client.delete_all_cookies()

    flag = os.getenv("FLAG", default="MetaCTF{Fake_Flag_For_Testing}")

    url = request.form.get("url")
    if not url:
        return make_response("No URL provided", 400)

    if not is_allowed_url(url):
        return make_response("URL not allowed for this challenge domain", 400)

    try:
        response = requests.get(url, allow_redirects=True, verify=False)
        status_code = response.status_code
        logger.info("Fetched URL %s with status %s", url, status_code)
    except requests.RequestException as e:
        logger.error("Error fetching URL %s: %s", url, e)
        return make_response(f"Error fetching URL: {e}", 502)

    # commit to visiting the page w/selenium
    # visit domain first, add cookie, then visit page
    parsed_url = urlparse(url)
    host = parsed_url.hostname
    if not host:
        return make_response("Invalid URL host", 400)
    logger.info("Selenium visiting URL: %s", url)
    client.get(f"{parsed_url.scheme}://{parsed_url.netloc}")
    client.add_cookie(
        {"name": "flag", "value": flag, "path": "/", "domain": host}
    )
    client.get(url)
    client.quit()

    if status_code == 200:
        logger.info("Successfully visited URL: %s", url)
        return make_response(f"Successfully visited {url}", status_code)
    else:
        logger.warning("Error status when visiting URL %s: %s", url, status_code)
        return make_response(f"Error visiting {url}", status_code)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=4000)
