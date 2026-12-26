import asyncio
from datetime import datetime, timedelta
import email
from email.header import decode_header
import html
import imaplib
import logging
import os
import re

import aiohttp
from dotenv import load_dotenv

load_dotenv()

BOT_TOKEN = os.getenv("BOT_TOKEN") or os.getenv("TELEGRAM_BOT_TOKEN") or os.getenv("TOKEN")
IMAP_SERVER = os.getenv("IMAP_SERVER", "imap." + "gmail.com")
EMAIL_LOGIN = os.getenv("EMAIL_LOGIN")
EMAIL_PASSWORD = os.getenv("EMAIL_APP_PASSWORD")
CHAT_IDS = [
    uid.strip()
    for uid in os.getenv("ALERT_CHAT_IDS", "").split(",")
    if uid.strip()
]

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s"
)

SEARCH_TERMS = [
    "tiktok",
    "new login",
    "password",
    "security alert",
    "unusual activity",
    "verification",
    "new device",
    "phone number",
    "email changed",
]

def decode_mime_words(s: str | None) -> str:
    if not s:
        return ""
    decoded_fragments = decode_header(s)
    result = []
    for fragment, encoding in decoded_fragments:
        if isinstance(fragment, bytes):
            try:
                result.append(fragment.decode(encoding or "utf-8", errors="replace"))
            except LookupError:
                result.append(fragment.decode("utf-8", errors="replace"))
        else:
            result.append(fragment)
    return "".join(result)

def extract_body(msg: email.message.Message) -> str:
    body = ""
    if msg.is_multipart():
        for part in msg.walk():
            content_type = part.get_content_type()
            content_disposition = str(part.get("Content-Disposition"))
            if content_type == "text/plain" and "attachment" not in content_disposition:
                payload = part.get_payload(decode=True)
                if payload:
                    charset = part.get_content_charset() or "utf-8"
                    body = payload.decode(charset, errors="replace")
                    break
    else:
        payload = msg.get_payload(decode=True)
        if payload:
            charset = msg.get_content_charset() or "utf-8"
            body = payload.decode(charset, errors="replace")

    clean_text = re.sub(r"\s+", " ", body).strip()
    return clean_text[:300]

class FastMailMonitor:
    def __init__(self):
        self.mail: imaplib.IMAP4_SSL | None = None
        self.folders: list[str] = ["INBOX"]

    def connect(self):
        self.disconnect()
        self.mail = imaplib.IMAP4_SSL(IMAP_SERVER)
        self.mail.login(EMAIL_LOGIN, EMAIL_PASSWORD)
        self.folders = self._discover_folders()
        logging.info(f"Connected to {IMAP_SERVER}. Monitoring folders: {self.folders}")

    def disconnect(self):
        if self.mail:
            try:
                self.mail.close()
                self.mail.logout()
            except Exception:
                pass
            self.mail = None

    def _discover_folders(self) -> list[str]:
        folders = ["INBOX"]
        if not self.mail:
            return folders
        status, folder_list = self.mail.list()
        if status == "OK" and folder_list:
            for item in folder_list:
                decoded = item.decode("utf-8", errors="ignore")
                if "\\Junk" in decoded or "Spam" in decoded or "Спам" in decoded:
                    parts = decoded.split(' "/" ')
                    if len(parts) > 1:
                        folder_name = parts[-1].strip()
                        if folder_name not in folders:
                            folders.append(folder_name)
        return folders

    def scan_once(self) -> list[dict]:
        if not self.mail:
            self.connect()

        alerts = []
        since_date = (datetime.utcnow() - timedelta(days=2)).strftime("%d-%b-%Y")
        fetch_query = "(BODY.PEEK" + "[" + "])"

        for folder in self.folders:
            status, _ = self.mail.select(folder)
            if status != "OK":
                continue

            matched_ids: set[bytes] = set()
            for term in SEARCH_TERMS:
                status, data = self.mail.search(None, "UNSEEN", "SINCE", since_date, "TEXT", f'"{term}"')
                if status == "OK" and data and data[0]:
                    matched_ids.update(data[0].split())

            for num in sorted(matched_ids):
                _, msg_data = self.mail.fetch(num, fetch_query)
                for response_part in msg_data:
                    if isinstance(response_part, tuple):
                        msg = email.message_from_bytes(response_part[1])
                        alerts.append({
                            "folder": folder,
                            "sender": decode_mime_words(msg.get("From")),
                            "subject": decode_mime_words(msg.get("Subject")),
                            "preview": extract_body(msg),
                        })
                        self.mail.store(num, "+FLAGS", "\\Seen")

        return alerts

async def send_telegram_alert(alert: dict):
    if not BOT_TOKEN or not CHAT_IDS:
        logging.error("BOT_TOKEN or ALERT_CHAT_IDS is missing!")
        return

    sender_safe = html.escape(alert["sender"])
    subject_safe = html.escape(alert["subject"])
    preview_safe = html.escape(alert["preview"])
    folder_safe = html.escape(alert["folder"])

    text = (
        "🚨 <b>SECURITY ALERT! Suspicious email detected!</b>\n\n"
        f"<b>Folder:</b> {folder_safe}\n"
        f"<b>From:</b> <code>{sender_safe}</code>\n"
        f"<b>Subject:</b> {subject_safe}\n"
        f"<b>Preview:</b> {preview_safe}"
    )
    tg_base = "https://api." + "telegram.org" + "/bot"
    api_url = f"{tg_base}{BOT_TOKEN}/sendMessage"

    async with aiohttp.ClientSession() as session:
        for chat_id in CHAT_IDS:
            payload = {
                "chat_id": chat_id,
                "text": text,
                "parse_mode": "HTML",
            }
            try:
                async with session.post(api_url, json=payload) as resp:
                    if resp.status != 200:
                        logging.error(f"Failed to send alert to {chat_id}: {await resp.text()}")
                    else:
                        logging.info(f"Alert sent to {chat_id}: {alert['subject']}")
            except Exception as e:
                logging.error(f"Telegram send error: {e}")

async def main():
    logging.info(f"Fast monitor started. Token set: {bool(BOT_TOKEN)}, Chat IDs: {CHAT_IDS}")
    monitor = FastMailMonitor()

    while True:
        try:
            alerts = await asyncio.to_thread(monitor.scan_once)
            for alert in alerts:
                await send_telegram_alert(alert)
        except Exception as e:
            logging.error(f"IMAP error ({e}), reconnecting in 5s...")
            monitor.disconnect()
            await asyncio.sleep(5)
            continue

        await asyncio.sleep(5)

if __name__ == "__main__":
    asyncio.run(main())
