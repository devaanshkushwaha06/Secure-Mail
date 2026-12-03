"""
Mail Service: SMTP Transmission and IMAP Retrieval Module.

Complies with the SecureMail PPT architecture:
- Mail and UI Layer: SMTP send, IMAP receive.
- Sends standard MIME emails with the secure cryptographic envelope attached or embedded.
- Receives/fetches secure packages over IMAP.
- Includes a Local Mail Spool (in SQLite) so live demonstrations work reliably
  without requiring external mail server credentials, while supporting real
  SMTP/IMAP connections when configured.
"""

import os
import json
import uuid
import imaplib
import smtplib
import sqlite3
import email
from email.message import EmailMessage
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.mime.application import MIMEApplication
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional, Tuple


class MailService:
    """Manages SMTP delivery, IMAP retrieval, and local mail spooling."""

    DB_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "securemail.db")

    @classmethod
    def init_mail_db(cls):
        """Initialize tables for local mail spool and mail server settings."""
        conn = sqlite3.connect(cls.DB_PATH)
        cursor = conn.cursor()

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS mail_spool (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                message_id TEXT NOT NULL UNIQUE,
                sender_email TEXT NOT NULL,
                recipient_email TEXT NOT NULL,
                subject TEXT NOT NULL,
                envelope_json TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'DELIVERED',
                created_at TEXT NOT NULL,
                is_read INTEGER DEFAULT 0
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS mail_config (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                smtp_host TEXT DEFAULT 'smtp.gmail.com',
                smtp_port INTEGER DEFAULT 587,
                smtp_user TEXT DEFAULT '',
                smtp_pass TEXT DEFAULT '',
                use_tls INTEGER DEFAULT 1,
                imap_host TEXT DEFAULT 'imap.gmail.com',
                imap_port INTEGER DEFAULT 993,
                imap_user TEXT DEFAULT '',
                imap_pass TEXT DEFAULT ''
            )
        """)

        # Ensure default config row exists
        cursor.execute("INSERT OR IGNORE INTO mail_config (id) VALUES (1)")
        conn.commit()
        conn.close()

    @classmethod
    def get_mail_config(cls) -> Dict[str, Any]:
        """Get current mail settings."""
        cls.init_mail_db()
        conn = sqlite3.connect(cls.DB_PATH)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM mail_config WHERE id = 1")
        row = cursor.fetchone()
        conn.close()
        return dict(row) if row else {}

    @classmethod
    def update_mail_config(cls, config: Dict[str, Any]):
        """Update mail configuration."""
        cls.init_mail_db()
        conn = sqlite3.connect(cls.DB_PATH)
        cursor = conn.cursor()
        cursor.execute("""
            UPDATE mail_config SET
                smtp_host = ?,
                smtp_port = ?,
                smtp_user = ?,
                smtp_pass = ?,
                use_tls = ?,
                imap_host = ?,
                imap_port = ?,
                imap_user = ?,
                imap_pass = ?
            WHERE id = 1
        """, (
            config.get("smtp_host", "smtp.gmail.com"),
            int(config.get("smtp_port", 587)),
            config.get("smtp_user", ""),
            config.get("smtp_pass", ""),
            int(config.get("use_tls", 1)),
            config.get("imap_host", "imap.gmail.com"),
            int(config.get("imap_port", 993)),
            config.get("imap_user", ""),
            config.get("imap_pass", "")
        ))
        conn.commit()
        conn.close()

    @classmethod
    def build_mime_email(
        cls,
        sender: str,
        recipient: str,
        subject: str,
        envelope: Dict[str, Any]
    ) -> MIMEMultipart:
        """Construct standard MIME email packaging the secure JSON envelope."""
        msg = MIMEMultipart("mixed")
        msg["From"] = sender
        msg["To"] = recipient
        msg["Subject"] = f"[SecureMail Encrypted] {subject}"
        msg["Date"] = email.utils.format_datetime(datetime.now(timezone.utc))
        # Format compliant Message-ID: if sending from gmail, let it use gmail.com or standard domain
        msg_id_val = envelope.get("message_id", "")
        if "@" in msg_id_val and msg_id_val.startswith("<") and msg_id_val.endswith(">"):
            msg["Message-ID"] = msg_id_val
        elif "@" in sender:
            sender_domain = sender.split("@")[-1]
            msg["Message-ID"] = email.utils.make_msgid(domain=sender_domain)
        else:
            msg["Message-ID"] = email.utils.make_msgid()

        msg["X-Mailer"] = "SecureMail-Desktop-App/1.0"

        # Plaintext body explanation for standard mail clients
        body_text = (
            "This is an encrypted message protected by SecureMail Hybrid Cryptography.\n\n"
            f"Encryption Algorithm: {envelope.get('algorithm', {}).get('encryption', 'AES-256-GCM')}\n"
            f"Key Wrapping: {envelope.get('algorithm', {}).get('key_wrapping', 'RSA-OAEP-SHA256')}\n"
            f"Digital Signature: {envelope.get('algorithm', {}).get('signature', 'RSA-PSS-SHA256')}\n"
            f"Sender Fingerprint: {envelope.get('sender_fingerprint', 'N/A')}\n"
            f"Recipient Fingerprint: {envelope.get('recipient_fingerprint', 'N/A')}\n"
            f"Message ID: {envelope.get('message_id', 'N/A')}\n\n"
            "The encrypted envelope is attached as 'secure_envelope.json'. "
            "Open it using the SecureMail decryptor to verify authenticity and read the contents."
        )
        msg.attach(MIMEText(body_text, "plain", "utf-8"))

        # Attach envelope as JSON application
        envelope_json_bytes = json.dumps(envelope, indent=2).encode("utf-8")
        att = MIMEApplication(envelope_json_bytes, _subtype="json")
        att.add_header("Content-Disposition", "attachment", filename="secure_envelope.json")
        msg.attach(att)

        return msg

    @classmethod
    def send_smtp_email(
        cls,
        sender_email: str,
        recipient_email: str,
        subject: str,
        envelope: Dict[str, Any],
        force_local: bool = False
    ) -> Dict[str, Any]:
        """
        Send encrypted envelope over SMTP or route to local spool.
        If SMTP credentials are provided and force_local is False, sends via real SMTP.
        Otherwise safely stores in local spool with full MIME packaging.
        """
        cls.init_mail_db()
        config = cls.get_mail_config()
        message_id = envelope.get("message_id") or f"<{uuid.uuid4()}@securemail.crypto>"
        envelope["message_id"] = message_id

        mime_msg = cls.build_mime_email(sender_email, recipient_email, subject, envelope)
        sent_real_smtp = False
        smtp_log = ""
        smtp_error = None

        # Check if real SMTP credentials are ready
        smtp_user = config.get("smtp_user", "").strip()
        smtp_pass = config.get("smtp_pass", "").strip()

        # If sending via real SMTP, ensure the MIME From matches the authenticated smtp_user
        effective_sender = smtp_user if (smtp_user and "@" in smtp_user and not force_local) else sender_email
        if effective_sender != sender_email:
            mime_msg.replace_header("From", effective_sender)

        if smtp_user and smtp_pass and not force_local:
            try:
                host = config.get("smtp_host", "smtp.gmail.com")
                port = int(config.get("smtp_port", 587))
                use_tls = bool(config.get("use_tls", 1))

                if port == 465:
                    server = smtplib.SMTP_SSL(host, port, timeout=10)
                else:
                    server = smtplib.SMTP(host, port, timeout=10)
                    if use_tls:
                        server.starttls()

                server.login(smtp_user, smtp_pass)
                server.send_message(mime_msg)
                server.quit()
                sent_real_smtp = True
                smtp_log = f"Sent to {recipient_email} via real SMTP server ({host}:{port})"
            except Exception as e:
                smtp_error = str(e)
                smtp_log = f"Real SMTP failed ({smtp_error}). Spooled locally."
        else:
            smtp_log = "Saved to local mail spool (Demonstration mode)."

        # Determine spool status label
        if sent_real_smtp:
            spool_status = "SENT_REAL_SMTP"
        elif smtp_error:
            spool_status = "SMTP_FAILED"
        else:
            spool_status = "DELIVERED_LOCAL"

        # Always save to local spool for record keeping and offline receiver testing
        conn = sqlite3.connect(cls.DB_PATH)
        cursor = conn.cursor()
        cursor.execute("""
            INSERT OR REPLACE INTO mail_spool (
                message_id, sender_email, recipient_email, subject, envelope_json, status, created_at, is_read
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 0)
        """, (
            message_id,
            effective_sender,
            recipient_email,
            subject,
            json.dumps(envelope, indent=2),
            spool_status,
            datetime.now(timezone.utc).isoformat()
        ))
        conn.commit()
        conn.close()

        return {
            "success": True,
            "message_id": message_id,
            "sent_real_smtp": sent_real_smtp,
            "smtp_error": smtp_error,
            "log": smtp_log,
            "recipient": recipient_email,
            "sender": effective_sender
        }

    @classmethod
    def list_inbox(cls, recipient_email: Optional[str] = None) -> List[Dict[str, Any]]:
        """List messages in the local inbox spool."""
        cls.init_mail_db()
        conn = sqlite3.connect(cls.DB_PATH)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()

        if recipient_email and recipient_email.strip():
            cursor.execute("""
                SELECT * FROM mail_spool
                WHERE recipient_email LIKE ?
                ORDER BY id DESC
            """, (f"%{recipient_email.strip()}%",))
        else:
            cursor.execute("SELECT * FROM mail_spool ORDER BY id DESC")

        rows = cursor.fetchall()
        messages = [dict(r) for r in rows]
        conn.close()
        return messages

    @classmethod
    def get_spooled_message(cls, message_id_or_db_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve a spooled message by its DB id or Message-ID string."""
        cls.init_mail_db()
        conn = sqlite3.connect(cls.DB_PATH)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()

        if str(message_id_or_db_id).isdigit():
            cursor.execute("SELECT * FROM mail_spool WHERE id = ?", (int(message_id_or_db_id),))
        else:
            cursor.execute("SELECT * FROM mail_spool WHERE message_id = ?", (str(message_id_or_db_id),))

        row = cursor.fetchone()
        conn.close()
        if row:
            res = dict(row)
            res["envelope"] = json.loads(res["envelope_json"])
            return res
        return None

    @classmethod
    def delete_spooled_message(cls, message_id_or_db_id: Any) -> bool:
        """Delete a spooled message by DB id or RFC Message-ID."""
        cls.init_mail_db()
        conn = sqlite3.connect(cls.DB_PATH)
        cursor = conn.cursor()
        if str(message_id_or_db_id).isdigit():
            cursor.execute("DELETE FROM mail_spool WHERE id = ?", (int(message_id_or_db_id),))
        else:
            cursor.execute("DELETE FROM mail_spool WHERE message_id = ?", (str(message_id_or_db_id),))
        deleted = cursor.rowcount > 0
        conn.commit()
        conn.close()
        return deleted

    @classmethod
    def clear_inbox(cls) -> int:
        """Clear all messages from the local mail spool."""
        cls.init_mail_db()
        conn = sqlite3.connect(cls.DB_PATH)
        cursor = conn.cursor()
        cursor.execute("DELETE FROM mail_spool")
        count = cursor.rowcount
        conn.commit()
        conn.close()
        return count

    @classmethod
    def fetch_imap_emails(cls) -> Dict[str, Any]:
        """
        Fetch secure mail envelopes from real IMAP server if credentials exist,
        or fetch from local spool.
        """
        cls.init_mail_db()
        config = cls.get_mail_config()
        imap_user = config.get("imap_user", "").strip()
        imap_pass = config.get("imap_pass", "").strip()

        if not imap_user or not imap_pass:
            # Fallback to local spool messages
            inbox_msgs = cls.list_inbox()
            return {
                "source": "local_spool",
                "count": len(inbox_msgs),
                "messages": inbox_msgs,
                "note": "Fetched from local secure mail spool (no IMAP server configured)."
            }

        try:
            host = config.get("imap_host", "imap.gmail.com")
            port = int(config.get("imap_port", 993))
            mail = imaplib.IMAP4_SSL(host, port, timeout=10)
            mail.login(imap_user, imap_pass)
            mail.select("INBOX")

            # Search for emails with subject tag
            status, data = mail.search(None, '(SUBJECT "[SecureMail Encrypted]")')
            if status != "OK":
                mail.logout()
                return {"source": "imap", "count": 0, "messages": [], "note": "No messages found."}

            msg_ids = data[0].split()
            fetched = []

            for m_id in msg_ids[-10:]:  # Last 10 messages
                status, msg_data = mail.fetch(m_id, "(RFC822)")
                if status == "OK" and msg_data:
                    raw_email = msg_data[0][1]
                    email_msg = email.message_from_bytes(raw_email)

                    # Look for attached secure_envelope.json
                    for part in email_msg.walk():
                        fn = part.get_filename()
                        if fn and fn.endswith(".json"):
                            content = part.get_payload(decode=True)
                            try:
                                env = json.loads(content.decode("utf-8"))
                                fetched.append({
                                    "message_id": email_msg.get("Message-ID", f"imap-{m_id.decode()}"),
                                    "sender_email": email_msg.get("From", ""),
                                    "subject": email_msg.get("Subject", ""),
                                    "date": email_msg.get("Date", ""),
                                    "envelope": env,
                                    "envelope_json": json.dumps(env, indent=2)
                                })
                            except Exception:
                                pass

            mail.logout()
            return {
                "source": "imap",
                "count": len(fetched),
                "messages": fetched,
                "note": f"Successfully retrieved {len(fetched)} secure messages from IMAP ({host})."
            }
        except Exception as e:
            # Fall back to local spool on network error
            inbox_msgs = cls.list_inbox()
            return {
                "source": "local_spool_fallback",
                "count": len(inbox_msgs),
                "messages": inbox_msgs,
                "error": f"IMAP connection failed ({str(e)}). Returned local spool."
            }
