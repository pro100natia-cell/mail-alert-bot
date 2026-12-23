import asyncio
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

KEYWORDS = [
    "tiktok",
    "new login",
    "password changed",
    "security alert",
    "unusual activity",
    "verification code",
    "new device",
    "phone number removed",
    "email changed",
    "вход с нового устройства",
    "новый вход",
    "смена пароля",
    "изменен пароль",
    "код подтверждения",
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

def get_folders_to_check(mail: imaplib.IMAP4_SSL) -> list[str]:
    folders = ["INBOX"]
    status, folder_list = mail.list()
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

def check_unseen_emails() -> list[dict]:
    alerts = []
    mail = imaplib.IMAP4_SSL(IMAP_SERVER)
    try:
        mail.login(EMAIL_LOGIN, EMAIL_PASSWORD)
        folders = get_folders_to_check(mail)
        fetch_query = "(BODY.PEEK" + "[" + "])"

        for folder in folders:
            status, _ = mail.select(folder)
            if status != "OK":
                continue

            status, messages = mail.search(None, "UNSEEN")
            if status != "OK" or not messages[0]:
                continue

                     nums = messages[0].split()[-15:]
                     logging.info(f"Checking latest {len(nums)} unseen email(s) in {folder}")

            for num in nums:
                _, msg_data = mail.fetch(num, fetch_query)
                for response_part in msg_data:
                    if isinstance(response_part, tuple):
                        msg = email.message_from_bytes(response_part[1])
                        subject = decode_mime_words(msg.get("Subject"))
                        sender = decode_mime_words(msg.get("From"))
                        preview = extract_body(msg)

                        combined = f"{subject} {sender} {preview}".lower()
                        if any(kw in combined for kw in KEYWORDS):
                            alerts.append({
                                "folder": folder,
                                "sender": sender,
                                "subject": subject,
                                "preview": preview,
                            })
                            mail.store(num, "+FLAGS", "\\Seen")
    finally:
        try:
            mail.close()
            mail.logout()
        except Exception:
            pass
    return alerts

async def send_telegram_alert(alert: dict):
    if not BOT_TOKEN:
        logging.error("BOT_TOKEN is empty! Add BOT_TOKEN in BotHost environment variables.")
        return
    if not CHAT_IDS:
        logging.error("ALERT_CHAT_IDS is empty! Add ALERT_CHAT_IDS in BotHost environment variables.")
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
                        logging.info(f"Alert successfully sent to {chat_id}")
            except Exception as e:
                logging.error(f"Telegram send error: {e}")

async def main():
    logging.info(f"Monitor started. Token set: {bool(BOT_TOKEN)}, Chat IDs: {CHAT_IDS}")
    while True:
        try:
            alerts = await asyncio.to_thread(check_unseen_emails)
            for alert in alerts:
                logging.warning(f"Alert triggered from {alert['folder']}: {alert['subject']}")
                await send_telegram_alert(alert)
        except Exception as e:
            logging.error(f"IMAP connection error (retrying in 10s): {e}")
            await asyncio.sleep(10)
            continue

        await asyncio.sleep(15)

if __name__ == "__main__":
    asyncio.run(main())
