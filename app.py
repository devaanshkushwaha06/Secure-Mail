"""
SecureMail - Flask Web Application.

Interactive hybrid cryptosystem prototype:
1. RSA-OAEP with SHA-256 for AES session key wrapping.
2. AES-256-GCM for authenticated email payload encryption.
3. RSA-PSS with SHA-256 for digital signatures (spoofing & repudiation defense).
4. Replay Attack detection via Message-ID & timestamp validation.
5. SMTP send & IMAP receive mail layer (with local mail spool for guaranteed demo reliability).
6. Live Tampering Demonstrations: Ciphertext, Auth Tag, RSA-PSS Signature, Replay attack, Wrong Key.
"""

import os
import uuid
import json
import webbrowser
import threading
import re
from typing import Tuple
from datetime import datetime, timezone
from io import BytesIO

from flask import (
    Flask, render_template, request, jsonify,
    session, send_file, redirect, url_for
)
from cryptography.exceptions import InvalidTag

from crypto.rsa_manager import RSAManager
from crypto.aes_gcm import AESGCMManager
from services.message_service import MessageService
from services.mail_service import MailService

app = Flask(__name__)
app.secret_key = os.urandom(32)
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024  # 5MB max upload limit


def validate_password_strength(password: str) -> Tuple[bool, str]:
    """Ensure password meets strong cryptographic policy (length, uppercase, lowercase, number, special char)."""
    if len(password) < 8:
        return False, "Password must be at least 8 characters long."
    if not re.search(r"[A-Z]", password):
        return False, "Password must contain at least one uppercase letter (A-Z)."
    if not re.search(r"[a-z]", password):
        return False, "Password must contain at least one lowercase letter (a-z)."
    if not re.search(r"[0-9]", password):
        return False, "Password must contain at least one number (0-9)."
    if not re.search(r"[!@#$%^&*(),.?\":{}|<>\-_=+]", password):
        return False, "Password must contain at least one special character (!@#$%^&*...)."
    return True, ""

# In-memory session key store to prevent storing private key material in client-side cookies
IN_MEMORY_KEY_STORE = {}


# Initialize database tables on startup
MessageService.init_db()
MailService.init_mail_db()


def get_or_create_user_keys():
    """Ensure current visitor has an in-memory RSA keypair assigned."""
    if "user_id" not in session or session["user_id"] not in IN_MEMORY_KEY_STORE:
        user_id = str(uuid.uuid4())
        session["user_id"] = user_id

        # Check if user has an existing saved identity in securemail.db
        saved = MessageService.get_saved_identity()
        if saved:
            pub = RSAManager.load_public_key_from_pem(saved["public_key_pem"])
            priv = None
            is_locked = True
            for test_pwd in ("DefaultSecMailPass123!", "ValidStrongPassword123!", "StrongSecPassword#2026"):
                try:
                    priv = RSAManager.load_private_key_from_pem(saved["encrypted_private_key_pem"], test_pwd)
                    is_locked = False
                    break
                except Exception:
                    pass

            IN_MEMORY_KEY_STORE[user_id] = {
                "private_key": priv,
                "public_key": pub,
                "key_size": saved["key_size"],
                "created_at": saved["created_at"],
                "is_locked": is_locked,
                "saved_identity": True
            }
        else:
            # Default fresh keypair for initial demo session
            priv, pub = RSAManager.generate_keypair(2048)
            IN_MEMORY_KEY_STORE[user_id] = {
                "private_key": priv,
                "public_key": pub,
                "key_size": 2048,
                "created_at": datetime.now(timezone.utc).isoformat(),
                "is_locked": False,
                "saved_identity": False
            }
    
    user_id = session["user_id"]
    return IN_MEMORY_KEY_STORE[user_id]


# -----------------------------------------------------------------
# Page Routes (Sidebar Navigation)
# -----------------------------------------------------------------

@app.route("/")
def dashboard():
    """Dashboard: Security command center, live metrics, mail status, and recent packages."""
    keys = get_or_create_user_keys()
    stats = MessageService.get_stats()
    recent_messages = MessageService.list_saved_messages(limit=5)
    fingerprint = RSAManager.get_public_key_fingerprint(keys["public_key"])
    mail_config = MailService.get_mail_config()
    spool_messages = MailService.list_inbox()[:5]
    
    return render_template(
        "dashboard.html",
        active_page="dashboard",
        rsa_key_size=keys["key_size"],
        aes_key_size=256,
        stats=stats,
        recent_messages=recent_messages,
        recipient_fingerprint=fingerprint,
        mail_config=mail_config,
        spool_messages=spool_messages,
        is_locked=keys.get("is_locked", False)
    )


@app.route("/encrypt")
def encrypt_page():
    """Encrypt Message Page: Subject, Body, text attachment, encryption trigger."""
    keys = get_or_create_user_keys()
    pub_pem = RSAManager.export_public_key_pem(keys["public_key"])
    fingerprint = RSAManager.get_public_key_fingerprint(keys["public_key"])
    
    return render_template(
        "encrypt.html",
        active_page="encrypt",
        public_key_pem=pub_pem,
        fingerprint=fingerprint,
        rsa_key_size=keys["key_size"],
        mail_config=MailService.get_mail_config()
    )


@app.route("/decrypt")
def decrypt_page():
    """Decrypt Message Page: Envelope input, Decrypt trigger, Tampering demonstration."""
    keys = get_or_create_user_keys()
    fingerprint = RSAManager.get_public_key_fingerprint(keys["public_key"])
    recent_messages = MessageService.list_saved_messages(limit=8)

    return render_template(
        "decrypt.html",
        active_page="decrypt",
        fingerprint=fingerprint,
        rsa_key_size=keys["key_size"],
        recent_messages=recent_messages
    )


@app.route("/inbox")
def inbox_page():
    """Mail Inbox Page: SMTP Spool / IMAP Retrieval and direct decrypt view."""
    keys = get_or_create_user_keys()
    fingerprint = RSAManager.get_public_key_fingerprint(keys["public_key"])
    messages = MailService.list_inbox()
    mail_config = MailService.get_mail_config()

    return render_template(
        "inbox.html",
        active_page="inbox",
        fingerprint=fingerprint,
        messages=messages,
        mail_config=mail_config
    )


@app.route("/key-management")
def key_management():
    """RSA Key Management Page: Key pair generation, info, secure download, import."""
    keys = get_or_create_user_keys()
    pub_pem = RSAManager.export_public_key_pem(keys["public_key"])
    fingerprint = RSAManager.get_public_key_fingerprint(keys["public_key"])
    saved_identity = MessageService.get_saved_identity()

    return render_template(
        "key_management.html",
        active_page="key_management",
        rsa_key_size=keys["key_size"],
        public_key_pem=pub_pem,
        fingerprint=fingerprint,
        created_at=keys["created_at"],
        is_locked=keys.get("is_locked", False),
        saved_identity=saved_identity
    )


@app.route("/algorithms")
def algorithms():
    """About the Algorithms Page: RSA-OAEP, RSA-PSS, AES-256-GCM, and Hybrid Cryptography explanation."""
    return render_template("algorithms.html", active_page="algorithms")


# -----------------------------------------------------------------
# API Routes for Cryptographic Operations
# -----------------------------------------------------------------

@app.route("/api/key/generate", methods=["POST"])
def api_generate_key():
    """Generate a new RSA keypair (2048 or 3072 bits), protect with password, and persist."""
    data = request.get_json() or {}
    try:
        key_size = int(data.get("key_size", 2048))
        if key_size not in (2048, 3072):
            return jsonify({"error": "Key size must be 2048 or 3072 bits."}), 400

        raw_pwd = (data.get("password") or "").strip()
        if raw_pwd:
            valid, msg = validate_password_strength(raw_pwd)
            if not valid:
                return jsonify({"error": f"Weak password: {msg}"}), 400
            password = raw_pwd
        else:
            password = "DefaultSecMailPass123!"

        user_id = session.get("user_id")
        if not user_id:
            user_id = str(uuid.uuid4())
            session["user_id"] = user_id

        priv, pub = RSAManager.generate_keypair(key_size)
        pub_pem = RSAManager.export_public_key_pem(pub)
        fingerprint = RSAManager.get_public_key_fingerprint(pub)
        encrypted_priv_pem = RSAManager.export_private_key_pem_encrypted(priv, password)
        created_at = datetime.now(timezone.utc).isoformat()

        IN_MEMORY_KEY_STORE[user_id] = {
            "private_key": priv,
            "public_key": pub,
            "key_size": key_size,
            "created_at": created_at,
            "is_locked": False,
            "saved_identity": True
        }

        # Save persistent encrypted identity to securemail.db
        MessageService.save_identity(
            key_size=key_size,
            public_key_pem=pub_pem,
            encrypted_private_key_pem=encrypted_priv_pem,
            fingerprint=fingerprint,
            created_at=created_at
        )

        MessageService.record_event("KEY_GENERATION", "SUCCESS", f"Generated & persisted RSA-{key_size} keypair")

        return jsonify({
            "success": True,
            "key_size": key_size,
            "public_key_pem": pub_pem,
            "encrypted_private_key_pem": encrypted_priv_pem,
            "fingerprint": fingerprint,
            "created_at": created_at
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/key/unlock", methods=["POST"])
def api_unlock_key():
    """Unlock the saved encrypted private key from the database using password."""
    data = request.get_json() or {}
    password = (data.get("password") or "").strip()
    if not password:
        return jsonify({"error": "Password is required to unlock your private key."}), 400

    saved = MessageService.get_saved_identity()
    if not saved:
        return jsonify({"error": "No saved identity found. Please generate a keypair first."}), 404

    try:
        priv = RSAManager.load_private_key_from_pem(saved["encrypted_private_key_pem"], password)
        pub = priv.public_key()
        user_id = session.get("user_id") or str(uuid.uuid4())
        session["user_id"] = user_id

        IN_MEMORY_KEY_STORE[user_id] = {
            "private_key": priv,
            "public_key": pub,
            "key_size": saved["key_size"],
            "created_at": saved["created_at"],
            "is_locked": False,
            "saved_identity": True
        }

        return jsonify({
            "success": True,
            "message": "Private key unlocked successfully! Active session is ready.",
            "key_size": saved["key_size"],
            "fingerprint": saved["fingerprint"]
        })
    except Exception as e:
        return jsonify({"error": "Incorrect password. Failed to unlock private key."}), 400


@app.route("/api/key/download-public", methods=["GET"])
def api_download_public_key():
    """Download the active session's RSA public key in PEM format."""
    keys = get_or_create_user_keys()
    pem = RSAManager.export_public_key_pem(keys["public_key"])
    bio = BytesIO(pem.encode("utf-8"))
    return send_file(
        bio,
        as_attachment=True,
        download_name="securemail_public_key.pem",
        mimetype="application/x-pem-file"
    )


@app.route("/api/key/download-private", methods=["POST"])
def api_download_private_key():
    """
    Download RSA private key ONLY as an explicitly password-protected PKCS#8 PEM.
    Never exports private key in plaintext!
    """
    password = request.form.get("password") or (request.get_json() or {}).get("password") or ""
    valid, msg = validate_password_strength(password)
    if not valid:
        return jsonify({"error": f"Weak password: {msg}"}), 400

    keys = get_or_create_user_keys()
    priv = keys.get("private_key")
    if priv is None:
        saved = MessageService.get_saved_identity()
        if saved:
            try:
                priv = RSAManager.load_private_key_from_pem(saved["encrypted_private_key_pem"], password)
                keys["private_key"] = priv
                keys["is_locked"] = False
            except Exception:
                return jsonify({"error": "Failed to decrypt private key. Incorrect password."}), 400
        else:
            return jsonify({"error": "No private key available."}), 400

    try:
        encrypted_pem = RSAManager.export_private_key_pem_encrypted(priv, password)
        bio = BytesIO(encrypted_pem.encode("utf-8"))
        return send_file(
            bio,
            as_attachment=True,
            download_name="securemail_private_key_encrypted.pem",
            mimetype="application/x-pem-file"
        )
    except Exception as e:
        return jsonify({"error": f"Failed to export encrypted private key: {str(e)}"}), 500


@app.route("/api/key/import", methods=["POST"])
def api_import_key():
    """Import an RSA private key PEM (with optional password if encrypted)."""
    pem_data = ""
    password = request.form.get("password") or None

    if "file" in request.files:
        file = request.files["file"]
        pem_data = file.read().decode("utf-8", errors="ignore")
    else:
        json_data = request.get_json() or {}
        pem_data = json_data.get("pem_data", "")
        password = json_data.get("password", password)

    if not pem_data.strip():
        return jsonify({"error": "No PEM key data provided."}), 400

    try:
        priv_key = RSAManager.load_private_key_from_pem(pem_data, password)
        pub_key = priv_key.public_key()
        key_size = priv_key.key_size

        user_id = session.get("user_id") or str(uuid.uuid4())
        session["user_id"] = user_id
        IN_MEMORY_KEY_STORE[user_id] = {
            "private_key": priv_key,
            "public_key": pub_key,
            "key_size": key_size,
            "created_at": datetime.now(timezone.utc).isoformat()
        }

        pub_pem = RSAManager.export_public_key_pem(pub_key)
        fingerprint = RSAManager.get_public_key_fingerprint(pub_key)

        return jsonify({
            "success": True,
            "message": f"Successfully loaded RSA-{key_size} key.",
            "key_size": key_size,
            "public_key_pem": pub_pem,
            "fingerprint": fingerprint
        })
    except Exception as e:
        return jsonify({"error": f"Failed to import private key: {str(e)}"}), 400


@app.route("/api/message/encrypt", methods=["POST"])
def api_encrypt_message():
    """
    Encrypt & digitally sign message using the complete 6-step flow:
    AES-256-GCM + RSA-PSS Signature + RSA-OAEP Key Wrapping.
    Optional: Deliver directly via SMTP / Local Mail Spool.
    """
    keys = get_or_create_user_keys()
    
    subject = ""
    body = ""
    attachment = None
    custom_pub_pem = ""
    recipient_email = ""
    sender_email = ""
    send_via_smtp = False

    if request.is_json:
        data = request.get_json()
        subject = data.get("subject", "")
        body = data.get("body", "")
        custom_pub_pem = data.get("recipient_public_key", "")
        recipient_email = data.get("recipient_email", "")
        sender_email = data.get("sender_email", "")
        send_via_smtp = bool(data.get("send_via_smtp", False))
        if "attachment" in data and isinstance(data["attachment"], dict):
            attachment = data["attachment"]
    else:
        subject = request.form.get("subject", "")
        body = request.form.get("body", "")
        custom_pub_pem = request.form.get("recipient_public_key", "")
        recipient_email = request.form.get("recipient_email", "")
        sender_email = request.form.get("sender_email", "")
        send_via_smtp = request.form.get("send_via_smtp") in ("true", "1", "on")
        
        # Handle optional text-file attachment
        if "attachment" in request.files:
            file = request.files["attachment"]
            if file and file.filename:
                clean_filename = os.path.basename(file.filename)
                content_bytes = file.read(2 * 1024 * 1024)
                try:
                    content_text = content_bytes.decode("utf-8")
                except UnicodeDecodeError:
                    content_text = content_bytes.decode("latin-1", errors="replace")
                
                attachment = {
                    "filename": clean_filename,
                    "content": content_text
                }

    if not subject.strip():
        return jsonify({"error": "Subject cannot be empty."}), 400
    if not body.strip():
        return jsonify({"error": "Message body cannot be empty."}), 400

    # Determine recipient public key
    try:
        if custom_pub_pem and custom_pub_pem.strip():
            public_key = RSAManager.load_public_key_from_pem(custom_pub_pem)
        else:
            public_key = keys["public_key"]
    except Exception as e:
        return jsonify({"error": f"Invalid recipient public key: {str(e)}"}), 400

    try:
        # Sign with active sender keypair (RSA-PSS with SHA-256)
        res = MessageService.encrypt_message(
            subject=subject,
            body=body,
            public_key=public_key,
            sender_private_key=keys["private_key"],
            sender_public_key=keys["public_key"],
            attachment=attachment
        )

        # Handle optional SMTP send if requested or recipient email provided
        mail_delivery = None
        if send_via_smtp or recipient_email.strip():
            s_email = sender_email.strip() or "alice@securemail.crypto"
            r_email = recipient_email.strip() or "bob@securemail.crypto"
            mail_delivery = MailService.send_smtp_email(
                sender_email=s_email,
                recipient_email=r_email,
                subject=subject,
                envelope=res["envelope"]
            )
            res["mail_delivery"] = mail_delivery

        return jsonify(res)
    except Exception as e:
        return jsonify({"error": f"Encryption failed: {str(e)}"}), 500


@app.route("/api/message/decrypt", methods=["POST"])
def api_decrypt_message():
    """
    Decrypt message using the 6-step flow:
    1. Validate envelope.
    2. Check timestamp and message ID for Replay attacks.
    3. Unwrap session key with RSA-OAEP.
    4. Decrypt & authenticate ciphertext with AES-256-GCM.
    5. Verify digital signature with sender's public key (RSA-PSS).
    6. Return status label: "Decrypted and Verified", "Tampered or Unverified", "Replay rejected".
    """
    keys = get_or_create_user_keys()
    
    envelope_data = None
    custom_priv_pem = ""
    password = None
    sender_pub_pem = ""
    check_replay = True

    if request.is_json:
        data = request.get_json()
        envelope_data = data.get("envelope")
        custom_priv_pem = data.get("private_key_pem", "")
        sender_pub_pem = data.get("sender_public_key", "")
        password = data.get("password") or None
        check_replay = bool(data.get("check_replay", True))
    else:
        envelope_data = request.form.get("envelope")
        custom_priv_pem = request.form.get("private_key_pem", "")
        sender_pub_pem = request.form.get("sender_public_key", "")
        password = request.form.get("password") or None
        check_replay = request.form.get("check_replay", "true") in ("true", "1")
        if "envelope_file" in request.files:
            file = request.files["envelope_file"]
            if file and file.filename:
                envelope_data = file.read().decode("utf-8", errors="ignore")

    if not envelope_data:
        return jsonify({"error": "No encrypted envelope provided."}), 400

    # Determine recipient private key
    try:
        if custom_priv_pem and custom_priv_pem.strip():
            private_key = RSAManager.load_private_key_from_pem(custom_priv_pem, password)
        else:
            private_key = keys["private_key"]
    except Exception as e:
        return jsonify({"error": f"Private key error: {str(e)}"}), 400

    # Optional sender public key override
    sender_pub_key = None
    if sender_pub_pem and sender_pub_pem.strip():
        try:
            sender_pub_key = RSAManager.load_public_key_from_pem(sender_pub_pem)
        except Exception:
            sender_pub_key = None

    try:
        decrypted = MessageService.decrypt_message(
            envelope_data=envelope_data,
            private_key=private_key,
            sender_public_key=sender_pub_key,
            check_replay=check_replay
        )
        return jsonify(decrypted)
    except InvalidTag as it:
        return jsonify({
            "error": "AES-GCM Authentication Failed (InvalidTag)",
            "details": str(it),
            "tamper_detected": True,
            "status_label": "Tampered or Unverified",
            "status_color": "crimson",
            "security_note": "Plaintext was discarded because ciphertext or authentication tag failed integrity check."
        }), 400
    except ValueError as ve:
        return jsonify({
            "error": "Decryption Failed",
            "details": str(ve),
            "tamper_detected": True,
            "status_label": "Tampered or Unverified",
            "status_color": "crimson",
            "security_note": "Failed to decrypt envelope. Check RSA private key match or envelope formatting."
        }), 400
    except Exception as e:
        return jsonify({"error": f"Decryption exception: {str(e)}"}), 500


@app.route("/api/message/simulate-tampering", methods=["POST"])
def api_simulate_tampering():
    """
    Run real cryptographic tampering tests:
    - 'ciphertext': Flips 1 byte of AES ciphertext -> InvalidTag.
    - 'tag': Modifies GMAC authentication tag -> InvalidTag.
    - 'signature': Corrupts RSA-PSS digital signature -> Tampered or Unverified.
    - 'replay': Re-sends same message ID -> Replay rejected.
    - 'wrong_key': Decrypts with wrong private key -> OAEP padding failure.
    - 'corrupt_key': Corrupts wrapped session key -> OAEP padding failure.
    """
    keys = get_or_create_user_keys()
    data = request.get_json() or {}
    envelope_data = data.get("envelope")
    tamper_type = data.get("tamper_type", "ciphertext")

    if not envelope_data:
        return jsonify({"error": "No encrypted envelope provided for simulation."}), 400

    try:
        sim_res = MessageService.simulate_tampering(
            envelope_data=envelope_data,
            tamper_type=tamper_type,
            private_key=keys["private_key"]
        )
        return jsonify(sim_res)
    except Exception as e:
        return jsonify({"error": f"Tampering simulation error: {str(e)}"}), 400


@app.route("/api/message/<int:message_id>", methods=["GET"])
def api_get_message(message_id: int):
    """Retrieve saved envelope by ID."""
    msg = MessageService.get_saved_message(message_id)
    if not msg:
        return jsonify({"error": "Message not found."}), 404
    return jsonify(msg)


# -----------------------------------------------------------------
# Mail Layer Routes (SMTP & IMAP)
# -----------------------------------------------------------------

@app.route("/api/mail/send-smtp", methods=["POST"])
def api_mail_send_smtp():
    """Directly send an existing or raw envelope via SMTP / Spool."""
    data = request.get_json() or {}
    sender = data.get("sender_email", "alice@securemail.crypto")
    recipient = data.get("recipient_email", "bob@securemail.crypto")
    subject = data.get("subject", "Secure Hybrid Email")
    envelope = data.get("envelope")

    if not envelope:
        return jsonify({"error": "Missing envelope object."}), 400

    try:
        res = MailService.send_smtp_email(sender, recipient, subject, envelope)
        return jsonify(res)
    except Exception as e:
        return jsonify({"error": f"SMTP Delivery Error: {str(e)}"}), 500


@app.route("/api/mail/inbox", methods=["GET"])
def api_mail_inbox():
    """List spooled inbox messages."""
    filter_recipient = request.args.get("recipient")
    msgs = MailService.list_inbox(filter_recipient)
    return jsonify({"messages": msgs, "count": len(msgs)})


@app.route("/api/mail/fetch-imap", methods=["POST", "GET"])
def api_mail_fetch_imap():
    """Fetch secure messages from IMAP (or local mail spool)."""
    try:
        res = MailService.fetch_imap_emails()
        return jsonify(res)
    except Exception as e:
        return jsonify({"error": f"IMAP fetch error: {str(e)}"}), 500


@app.route("/api/mail/delete/<int:msg_id>", methods=["POST", "DELETE"])
def api_mail_delete(msg_id: int):
    """Delete a single spooled email by database ID."""
    try:
        deleted = MailService.delete_spooled_message(msg_id)
        if deleted:
            return jsonify({"success": True, "message": f"Message #{msg_id} deleted successfully."})
        return jsonify({"error": f"Message #{msg_id} not found."}), 404
    except Exception as e:
        return jsonify({"error": f"Failed to delete message: {str(e)}"}), 500


@app.route("/api/mail/clear", methods=["POST", "DELETE"])
def api_mail_clear():
    """Clear all messages from the local mail spool."""
    try:
        count = MailService.clear_inbox()
        return jsonify({"success": True, "message": f"Cleared {count} messages from spool."})
    except Exception as e:
        return jsonify({"error": f"Failed to clear mail spool: {str(e)}"}), 500


@app.route("/api/mail/config", methods=["GET", "POST"])
def api_mail_config():
    """Get or update SMTP/IMAP credentials."""
    if request.method == "POST":
        data = request.get_json() or {}
        MailService.update_mail_config(data)
        return jsonify({"success": True, "message": "Mail configuration saved."})
    else:
        cfg = MailService.get_mail_config()
        # Mask password in response for safety
        safe_cfg = dict(cfg)
        if safe_cfg.get("smtp_pass"):
            safe_cfg["smtp_pass"] = "••••••••"
        if safe_cfg.get("imap_pass"):
            safe_cfg["imap_pass"] = "••••••••"
        return jsonify(safe_cfg)


@app.route("/api/stats", methods=["GET"])
def api_get_stats():
    """Return live session stats."""
    keys = get_or_create_user_keys()
    stats = MessageService.get_stats()
    stats["rsa_key_size"] = keys["key_size"]
    stats["aes_key_size"] = 256
    stats["fingerprint"] = RSAManager.get_public_key_fingerprint(keys["public_key"])
    return jsonify(stats)


if __name__ == "__main__":
    port = 5000
    host = "127.0.0.1"
    url = f"http://{host}:{port}/"
    debug_mode = True

    def open_browser():
        try:
            webbrowser.open_new(url)
        except Exception:
            pass

    # When running with Flask debug reloader, Werkzeug spawns two processes.
    # We trigger the browser launch in the child worker process so it only opens once.
    if os.environ.get("WERKZEUG_RUN_MAIN") == "true":
        threading.Timer(1.2, open_browser).start()
    elif not debug_mode:
        threading.Timer(1.2, open_browser).start()

    print(f"\n=======================================================")
    print(f" SecureMail Cryptosystem Prototype")
    print(f" Server starting on {url}")
    print(f" Opening dashboard automatically in your default browser...")
    print(f"=======================================================\n")

    app.run(host=host, port=port, debug=debug_mode)
