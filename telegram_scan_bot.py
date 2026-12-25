#!/usr/bin/env python3
"""
telegram_scan_bot.py
---------------------
Private Telegram bot (sirf aapke liye, apna USER_ID check karta hai):

  /scan <url>   -> URL ka passive security scan karta hai (headers, exposed
                    files, cookies, SSL) aur result JSON + bugs .txt me
                    save karke aapko Telegram par bhej deta hai.
  /open <url>   -> Ek Mini App button bhejta hai jisse wo URL Telegram ke
                    andar (webview) khul jaye. Aap us mini-app ke andar
                    khud apne haath se login/register karte hain -- bot
                    kisi ke bhi credentials khud nahi bharta.

  Koi bhi command normal message ke through bhi bheja ja sakta hai: agar
  aap sirf ek http(s):// link bhej do, bot dono option (Scan / Open as
  Mini App) ke buttons de dega.

  Har scan ke baad JSON + TXT files turant Telegram par bhej di jaati
  hain, aur bhejne ke turant baad local disk se delete ho jaati hain --
  isliye server par purani scan files jama nahi hoti.

SIRF apni khud ki website / apne authorized targets ke liye use karein.

Setup:
    pip install python-telegram-bot==21.* requests

Run:
    python telegram_scan_bot.py
"""

import json
import logging
import os
import re
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse

import requests
from telegram import (
    Update,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    WebAppInfo,
)
from telegram.ext import (
    ApplicationBuilder,
    CommandHandler,
    MessageHandler,
    ContextTypes,
    CallbackQueryHandler,
    filters,
)

# =====================================================================
# CONFIG -- yahan apna bot token aur apna Telegram user id paste karein
# =====================================================================
BOT_TOKEN = "8603926268:AAENp79zLzyNelGA72pCvRGL-OtSSjv7eBA"
ALLOWED_USER_ID = 1722512205  # <-- apna Telegram numeric user id yahan daalein (int)

# Mini App ke liye HTTPS URL zaroori hai (Telegram sirf https allow karta hai).
# Agar aap "Open" button se seedha target site hi kholna chahte hain, URL
# wahi use hoga jo user bhejega (bashart wo https ho).
# =====================================================================

logging.basicConfig(
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    level=logging.INFO,
)
log = logging.getLogger("scan_bot")

SENSITIVE_PATHS = [
    ".env", ".git/config", ".git/HEAD", "wp-config.php", "config.php.bak",
    "backup.zip", "admin", "phpinfo.php", ".DS_Store", "server-status",
    ".well-known/security.txt",
]

SECURITY_HEADERS_EXPECTED = [
    "content-security-policy",
    "strict-transport-security",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
]

def now_iso():
    return datetime.now(timezone.utc).isoformat()

def is_allowed(update: Update) -> bool:
    user = update.effective_user
    if user is None:
        return False
    if ALLOWED_USER_ID in (0, None):
        log.warning("ALLOWED_USER_ID set nahi hai -- sabko access mil raha hai!")
        return True
    return user.id == ALLOWED_USER_ID

def normalize_url(raw: str) -> str:
    raw = raw.strip()
    if not re.match(r"^https?://", raw, re.IGNORECASE):
        raw = "https://" + raw
    return raw

# ---------------------------------------------------------------------
# Scan logic
# ---------------------------------------------------------------------

def check_ssl(hostname: str, port: int = 443):
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=6) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                return {"ok": True, "cert": {
                    "issuer": cert.get("issuer"),
                    "notAfter": cert.get("notAfter"),
                    "subject": cert.get("subject"),
                }}
    except Exception as e:
        return {"ok": False, "error": str(e)}

def run_scan(url: str) -> dict:
    url = normalize_url(url)
    parsed = urlparse(url)
    result = {
        "target_url": url,
        "scanned_at": now_iso(),
        "main_request": {},
        "headers_check": {},
        "sensitive_paths": [],
        "cookies": [],
        "ssl": {},
        "bugs": [],
    }

    def add_bug(title, detail=""):
        result["bugs"].append({"title": title, "detail": detail})

    # Main page fetch
    try:
        resp = requests.get(url, timeout=12, allow_redirects=True)
        result["main_request"] = {
            "status_code": resp.status_code,
            "final_url": resp.url,
            "headers": dict(resp.headers),
            "elapsed_ms": int(resp.elapsed.total_seconds() * 1000),
            "content_length": len(resp.content),
        }
        result["cookies"] = [
            {
                "name": c.name,
                "domain": c.domain,
                "secure": c.secure,
                "httponly": "httponly" in [k.lower() for k in c._rest.keys()],
            }
            for c in resp.cookies
        ]

        lower_headers = {k.lower(): v for k, v in resp.headers.items()}
        missing = [h for h in SECURITY_HEADERS_EXPECTED if h not in lower_headers]
        result["headers_check"] = {
            "present": {h: lower_headers[h] for h in SECURITY_HEADERS_EXPECTED if h in lower_headers},
            "missing": missing,
        }
        if missing:
            add_bug("Missing security headers", ", ".join(missing))

        if parsed.scheme != "https":
            add_bug("Target HTTP par hai, HTTPS nahi", url)

        for c in result["cookies"]:
            issues = []
            if not c["secure"]:
                issues.append("Secure flag missing")
            if not c["httponly"]:
                issues.append("HttpOnly flag missing")
            if issues:
                add_bug(f"Cookie '{c['name']}' kamzor hai", ", ".join(issues))

    except Exception as e:
        result["main_request"] = {"error": str(e)}
        add_bug("Main page fetch failed", str(e))

    # Sensitive paths
    base = f"{parsed.scheme}://{parsed.netloc}"
    for path in SENSITIVE_PATHS:
        target = urljoin(base + "/", path)
        try:
            r = requests.get(target, timeout=8)
            entry = {"path": path, "url": target, "status": r.status_code}
            result["sensitive_paths"].append(entry)
            if r.status_code == 200:
                add_bug(f"Sensitive path publicly accessible: {target}", f"HTTP {r.status_code}")
        except Exception:
            continue

    # SSL check
    if parsed.scheme == "https":
        result["ssl"] = check_ssl(parsed.hostname)
        if not result["ssl"].get("ok"):
            add_bug("SSL/TLS check fail", result["ssl"].get("error", ""))

    return result

def save_outputs(result: dict):
    safe_host = re.sub(r"[^a-zA-Z0-9]+", "_", urlparse(result["target_url"]).netloc)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    json_path = f"scan_{safe_host}_{ts}.json"
    txt_path = f"bugs_{safe_host}_{ts}.txt"

    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2, ensure_ascii=False)

    with open(txt_path, "w", encoding="utf-8") as f:
        f.write(f"Bug Scan Report - {result['target_url']}
")
        f.write(f"Generated: {result['scanned_at']}
")
        f.write("=" * 60 + "

")
        if not result["bugs"]:
            f.write("Koi bug/issue nahi mila.
")
        else:
            for b in result["bugs"]:
                f.write(f"- {b['title']}
")
                if b["detail"]:
                    f.write(f"    -> {b['detail']}
")
                f.write("
")

    return json_path, txt_path

def format_summary(result: dict) -> str:
    bugs = result["bugs"]
    lines = [
        f"🔍 Scan complete: {result['target_url']}",
        f"Status: {result['main_request'].get('status_code', 'N/A')}",
        f"Bugs/issues found: {len(bugs)}",
    ]
    for b in bugs[:8]:
        lines.append(f"  • {b['title']}")
    if len(bugs) > 8:
        lines.append(f"  ...aur {len(bugs) - 8} issues (pure JSON/TXT file me dekhein)")
    return "
".join(lines)

# ---------------------------------------------------------------------
# Telegram handlers
# ---------------------------------------------------------------------

def url_buttons(url: str):
    url = normalize_url(url)
    buttons = [
        [InlineKeyboardButton("🔍 Scan karo", callback_data=f"scan|{url}")],
    ]
    if url.startswith("https://"):
        buttons.append(
            [InlineKeyboardButton("🌐 Mini App me kholo", web_app=WebAppInfo(url=url))]
        )
    else:
        buttons.append(
            [InlineKeyboardButton("🌐 Browser me kholo", url=url)]
        )
    return InlineKeyboardMarkup(buttons)

async def start_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not is_allowed(update):
        await update.message.reply_text("Yeh bot private hai, aapko access nahi hai.")
        return
    await update.message.reply_text(
        "Namaste! Mujhe koi bhi link bhejo.

"
        "Commands:
"
        "/scan <url> - security scan + bugs report
"
        "/open <url> - Mini App me link kholo (khud login/register karne ke liye)"
    )

async def scan_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not is_allowed(update):
        return
    if not context.args:
        await update.message.reply_text("Use: /scan https://example.com")
        return
    url = normalize_url(" ".join(context.args))
    await do_scan_and_reply(update, url)

async def open_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not is_allowed(update):
        return
    if not context.args:
        await update.message.reply_text("Use: /open https://example.com")
        return
    url = normalize_url(" ".join(context.args))
    await update.message.reply_text(
        f"Kholne ke liye tap karein:",
        reply_markup=url_buttons(url),
    )

async def send_files_then_delete(message, json_path: str, txt_path: str):
    """Dono files Telegram par bhejta hai, phir turant local disk se delete
    kar deta hai taaki purani scan files jama na hon."""
    for path in (json_path, txt_path):
        try:
            with open(path, "rb") as f:
                await message.reply_document(document=f, filename=os.path.basename(path))
        except Exception as e:
            log.error(f"File bhejne me error ({path}): {e}")
        finally:
            try:
                os.remove(path)
                log.info(f"Deleted local file: {path}")
            except OSError as e:
                log.warning(f"File delete nahi ho payi ({path}): {e}")

async def do_scan_and_reply(update: Update, url: str):
    msg = update.effective_message
    await msg.reply_text(f"Scanning {url} ...")
    result = run_scan(url)
    json_path, txt_path = save_outputs(result)
    await msg.reply_text(format_summary(result))
    await send_files_then_delete(msg, json_path, txt_path)

async def plain_message(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not is_allowed(update):
        return
    text = (update.message.text or "").strip()
    if re.match(r"^(https?://)?[\w.-]+\.[a-zA-Z]{2,}", text):
        url = normalize_url(text)
        await update.message.reply_text(
            "Kya karna hai is link ke saath?",
            reply_markup=url_buttons(url),
        )
    else:
        await update.message.reply_text("Mujhe ek http(s) link bhejein, ya /scan /open use karein.")

async def button_callback(update: Update, context: ContextTypes.DEFAULT_TYPE):
    query = update.callback_query
    if query is None or not query.from_user:
        return
    if ALLOWED_USER_ID not in (0, None) and query.from_user.id != ALLOWED_USER_ID:
        await query.answer("Access denied.")
        return
    await query.answer()
    data = query.data or ""
    if data.startswith("scan|"):
        url = data.split("|", 1)[1]
        await query.message.reply_text(f"Scanning {url} ...")
        result = run_scan(url)
        json_path, txt_path = save_outputs(result)
        await query.message.reply_text(format_summary(result))
        await send_files_then_delete(query.message, json_path, txt_path)

def main():
    if BOT_TOKEN in ("", "PASTE_YOUR_BOT_TOKEN_HERE"):
        raise SystemExit("BOT_TOKEN config me set karein.")
    if ALLOWED_USER_ID in (0, None):
        log.warning("ALLOWED_USER_ID set nahi hai! Abhi koi bhi is bot ko use kar sakta hai.")

    app = ApplicationBuilder().token(BOT_TOKEN).build()
    app.add_handler(CommandHandler("start", start_cmd))
    app.add_handler(CommandHandler("scan", scan_cmd))
    app.add_handler(CommandHandler("open", open_cmd))
    app.add_handler(CallbackQueryHandler(button_callback))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, plain_message))

    log.info("Bot started. Polling...")
    app.run_polling()

if __name__ == "__main__":
    main()
