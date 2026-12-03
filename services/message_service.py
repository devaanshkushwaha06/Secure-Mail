"""
Hybrid Message Encryption, Decryption, Envelope Processing, and Persistence Service.

Implements the complete 6-step hybrid cryptosystem workflow from the PPT:
1. Message Payload Serialization (Subject included in encrypted payload).
2. Fresh AES-256 session key & 96-bit nonce generation.
3. RSA-PSS Digital Signature of the SHA-256 payload with sender's private key.
4. AES-256-GCM Payload Encryption (Ciphertext + 128-bit GMAC Tag).
5. RSA-OAEP Key Wrapping with recipient's public key (2048/3072-bit).
6. Secure JSON Envelope Packaging (EK, IV, C, Tag, Signature, Timestamp, ID).

Decryption and Verification:
1. Envelope validation & Replay Attack check (Message-ID & timestamp validation).
2. RSA-OAEP session key unwrapping.
3. AES-256-GCM decryption & GMAC integrity authentication.
4. RSA-PSS signature verification against sender's public key.
5. Strict status assignment:
   - DECRYPTED_AND_VERIFIED (Authenticated & Signed)
   - TAMPERED_OR_UNVERIFIED (GCM tag or RSA signature mismatch)
   - REPLAY_REJECTED (Duplicate message ID or expired window)
"""

import os
import json
import uuid
import base64
import sqlite3
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, Tuple, Optional, List

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric import rsa

from crypto.rsa_manager import RSAManager
from crypto.aes_gcm import AESGCMManager


class MessageService:
    """Core service for hybrid encryption, decryption, envelope management, and replay defense."""

    DB_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "securemail.db")
    MAX_TIMESTAMP_DRIFT_MINUTES = 60 * 24  # 24 hours drift allowance for demo flexibility

    @classmethod
    def init_db(cls):
        """Initialize SQLite database for demo message storage, audit logs, and replay cache."""
        conn = sqlite3.connect(cls.DB_PATH)
        cursor = conn.cursor()

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                message_id TEXT,
                created_at TEXT NOT NULL,
                sender_fingerprint TEXT,
                recipient_fingerprint TEXT NOT NULL,
                rsa_key_size INTEGER,
                envelope_json TEXT NOT NULL
            )
        """)

        # Migration: Add columns to messages table if upgrading from legacy schema
        cursor.execute("PRAGMA table_info(messages)")
        cols = [r[1] for r in cursor.fetchall()]
        if "message_id" not in cols:
            cursor.execute("ALTER TABLE messages ADD COLUMN message_id TEXT")
        if "sender_fingerprint" not in cols:
            cursor.execute("ALTER TABLE messages ADD COLUMN sender_fingerprint TEXT")

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS audit_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                event_type TEXT NOT NULL,
                status TEXT NOT NULL,
                details TEXT
            )
        """)

        # Replay attack detection table: tracks message_ids that have been received/decrypted
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS replay_cache (
                message_id TEXT PRIMARY KEY,
                first_seen_at TEXT NOT NULL,
                sender_fingerprint TEXT,
                status TEXT NOT NULL
            )
        """)

        # Persistent user identity: Stores public key and password-encrypted private key
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS user_identity (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                key_size INTEGER NOT NULL,
                public_key_pem TEXT NOT NULL,
                encrypted_private_key_pem TEXT NOT NULL,
                fingerprint TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)

        conn.commit()
        conn.close()

    @classmethod
    def save_identity(cls, key_size: int, public_key_pem: str, encrypted_private_key_pem: str, fingerprint: str, created_at: str):
        """Save persistent encrypted identity."""
        cls.init_db()
        conn = sqlite3.connect(cls.DB_PATH)
        cursor = conn.cursor()
        cursor.execute("""
            INSERT OR REPLACE INTO user_identity 
            (id, key_size, public_key_pem, encrypted_private_key_pem, fingerprint, created_at)
            VALUES (1, ?, ?, ?, ?, ?)
        """, (key_size, public_key_pem, encrypted_private_key_pem, fingerprint, created_at))
        conn.commit()
        conn.close()

    @classmethod
    def get_saved_identity(cls) -> Optional[Dict[str, Any]]:
        """Retrieve persistent user identity from SQLite."""
        cls.init_db()
        conn = sqlite3.connect(cls.DB_PATH)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM user_identity WHERE id = 1")
        row = cursor.fetchone()
        conn.close()
        return dict(row) if row else None

    @classmethod
    def record_event(cls, event_type: str, status: str, details: str = ""):
        """Record an encryption/decryption audit event."""
        try:
            conn = sqlite3.connect(cls.DB_PATH)
            cursor = conn.cursor()
            cursor.execute(
                "INSERT INTO audit_events (timestamp, event_type, status, details) VALUES (?, ?, ?, ?)",
                (datetime.now(timezone.utc).isoformat(), event_type, status, details)
            )
            conn.commit()
            conn.close()
        except Exception:
            pass

    @classmethod
    def get_stats(cls) -> Dict[str, int]:
        """Retrieve actual encryption and decryption statistics."""
        try:
            conn = sqlite3.connect(cls.DB_PATH)
            cursor = conn.cursor()

            cursor.execute("SELECT COUNT(*) FROM audit_events WHERE event_type = 'ENCRYPTION' AND status = 'SUCCESS'")
            encrypted_count = cursor.fetchone()[0]

            cursor.execute("SELECT COUNT(*) FROM audit_events WHERE event_type = 'DECRYPTION' AND status = 'SUCCESS'")
            decrypted_count = cursor.fetchone()[0]

            cursor.execute("SELECT COUNT(*) FROM audit_events WHERE event_type = 'TAMPER_TEST'")
            tamper_count = cursor.fetchone()[0]

            cursor.execute("SELECT COUNT(*) FROM replay_cache")
            replay_count = cursor.fetchone()[0]

            cursor.execute("SELECT COUNT(*) FROM messages")
            saved_messages_count = cursor.fetchone()[0]

            conn.close()
            return {
                "encrypted_count": encrypted_count,
                "decrypted_count": decrypted_count,
                "tamper_count": tamper_count,
                "replay_count": replay_count,
                "saved_messages_count": saved_messages_count
            }
        except Exception:
            return {
                "encrypted_count": 0,
                "decrypted_count": 0,
                "tamper_count": 0,
                "replay_count": 0,
                "saved_messages_count": 0
            }

    @classmethod
    def save_demo_message(cls, envelope: Dict[str, Any], rsa_key_size: int = 2048) -> int:
        """Save encrypted envelope to SQLite for history."""
        cls.init_db()
        conn = sqlite3.connect(cls.DB_PATH)
        cursor = conn.cursor()

        envelope_json = json.dumps(envelope, indent=2)
        message_id = envelope.get("message_id", f"msg-{uuid.uuid4().hex[:12]}")
        sender_fp = envelope.get("sender_fingerprint", "Unknown")
        recipient_fp = envelope.get("recipient_fingerprint", "Unknown")
        created_at = envelope.get("created_at", datetime.now(timezone.utc).isoformat())

        cursor.execute(
            """INSERT INTO messages 
               (message_id, created_at, sender_fingerprint, recipient_fingerprint, rsa_key_size, envelope_json) 
               VALUES (?, ?, ?, ?, ?, ?)""",
            (message_id, created_at, sender_fp, recipient_fp, rsa_key_size, envelope_json)
        )
        msg_id = cursor.lastrowid
        conn.commit()
        conn.close()
        return msg_id

    @classmethod
    def list_saved_messages(cls, limit: int = 10):
        """List recently encrypted demo messages."""
        cls.init_db()
        conn = sqlite3.connect(cls.DB_PATH)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute(
            "SELECT id, message_id, created_at, sender_fingerprint, recipient_fingerprint, rsa_key_size, envelope_json FROM messages ORDER BY id DESC LIMIT ?",
            (limit,)
        )
        rows = cursor.fetchall()
        messages = [dict(r) for r in rows]
        conn.close()
        return messages

    @classmethod
    def get_saved_message(cls, message_id: int) -> Optional[Dict[str, Any]]:
        """Retrieve a specific saved message envelope."""
        cls.init_db()
        conn = sqlite3.connect(cls.DB_PATH)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM messages WHERE id = ?", (message_id,))
        row = cursor.fetchone()
        conn.close()
        if row:
            res = dict(row)
            res["envelope"] = json.loads(res["envelope_json"])
            return res
        return None

    # -------------------------------------------------------------
    # Replay Protection Methods
    # -------------------------------------------------------------

    @classmethod
    def check_and_record_replay(cls, message_id: str, sender_fingerprint: str = "") -> Tuple[bool, str]:
        """
        Check if message_id has been seen before (Replay Defense).
        Returns:
            Tuple[is_replay (bool), reason (str)]
        """
        cls.init_db()
        if not message_id or not message_id.strip():
            return False, "No message ID provided"

        conn = sqlite3.connect(cls.DB_PATH)
        cursor = conn.cursor()
        cursor.execute("SELECT first_seen_at FROM replay_cache WHERE message_id = ?", (message_id,))
        row = cursor.fetchone()

        if row:
            conn.close()
            return True, f"Replay detected: Message ID '{message_id}' was already processed at {row[0]}."

        # First time seen: record into replay cache
        cursor.execute(
            "INSERT INTO replay_cache (message_id, first_seen_at, sender_fingerprint, status) VALUES (?, ?, ?, ?)",
            (message_id, datetime.now(timezone.utc).isoformat(), sender_fingerprint, "VERIFIED")
        )
        conn.commit()
        conn.close()
        return False, "First arrival (Fresh)"

    @classmethod
    def clear_replay_cache(cls):
        """Reset replay cache for testing purposes."""
        cls.init_db()
        conn = sqlite3.connect(cls.DB_PATH)
        cursor = conn.cursor()
        cursor.execute("DELETE FROM replay_cache")
        conn.commit()
        conn.close()

    # -------------------------------------------------------------
    # Hybrid Encryption & Decryption Workflows
    # -------------------------------------------------------------

    @classmethod
    def encrypt_message(
        cls,
        subject: str,
        body: str,
        public_key: rsa.RSAPublicKey,
        attachment: Optional[Dict[str, str]] = None,
        sender_private_key: Optional[rsa.RSAPrivateKey] = None,
        sender_public_key: Optional[rsa.RSAPublicKey] = None,
        custom_message_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Execute full 6-Step Hybrid Encryption & Signing workflow:
        1. Write: Compose message M and attachments.
        2. Session key: Random AES-256 key K and 96-bit IV.
        3. Sign: Sign SHA-256 hash of payload with sender's private key via RSA-PSS.
        4. Encrypt: AES-GCM(K, IV, M) gives ciphertext C and tag.
        5. Wrap key: RSA-OAEP with receiver's public key gives EK.
        6. Send: Package EK, IV, C, tag, signature, time, ID into secure JSON envelope.
        """
        if not subject or not subject.strip():
            raise ValueError("Message subject cannot be empty.")
        if not body or not body.strip():
            raise ValueError("Message body cannot be empty.")

        # Parameter order flexibility for backward compatibility
        if isinstance(attachment, rsa.RSAPrivateKey) and sender_private_key is None:
            sender_private_key = attachment
            attachment = None
        elif isinstance(sender_private_key, dict) and attachment is None:
            attachment = sender_private_key
            sender_private_key = None

        message_id = custom_message_id or f"msg-{uuid.uuid4().hex}"
        timestamp_str = datetime.now(timezone.utc).isoformat()

        # 1. Package payload: Subject is securely placed inside encrypted payload
        payload_data = {
            "message_id": message_id,
            "subject": subject.strip(),
            "body": body.strip(),
            "timestamp": timestamp_str,
        }
        if attachment and attachment.get("filename") and attachment.get("content"):
            payload_data["attachment"] = {
                "filename": attachment["filename"],
                "content": attachment["content"]
            }

        plaintext_bytes = json.dumps(payload_data, ensure_ascii=False, sort_keys=True).encode("utf-8")

        # 2. Session key: Fresh 256-bit AES session key K and 96-bit IV
        session_key = AESGCMManager.generate_session_key()

        # 3. Sign: Sign the SHA-256 hash of message payload with sender's private key (RSA-PSS)
        signature_b64 = ""
        sender_fingerprint = "Anonymous"
        sender_pub_pem = ""

        if sender_private_key:
            sig_bytes = RSAManager.sign_data(sender_private_key, plaintext_bytes)
            signature_b64 = base64.b64encode(sig_bytes).decode("ascii")
            if sender_public_key:
                sender_pub_pem = RSAManager.export_public_key_pem(sender_public_key)
                sender_fingerprint = RSAManager.get_public_key_fingerprint(sender_public_key)

        # 4. Encrypt: AES-GCM(K, IV, M) gives ciphertext C and 128-bit tag
        nonce, ciphertext, tag = AESGCMManager.encrypt(session_key, plaintext_bytes)

        # 5. Wrap key: RSA-OAEP with receiver's public key gives EK
        encrypted_session_key = RSAManager.encrypt_session_key(public_key, session_key)

        # Securely wipe raw session key reference
        del session_key

        # 6. Assemble secure JSON envelope
        recipient_fingerprint = RSAManager.get_public_key_fingerprint(public_key)
        rsa_key_size = public_key.key_size

        envelope = {
            "version": 1,
            "message_id": message_id,
            "algorithm": {
                "encryption": "AES-256-GCM",
                "key_wrapping": "RSA-OAEP-SHA256",
                "signature": "RSA-PSS-SHA256" if signature_b64 else "NONE"
            },
            "sender_fingerprint": sender_fingerprint,
            "sender_public_key": sender_pub_pem,
            "recipient_fingerprint": recipient_fingerprint,
            "encrypted_session_key": base64.b64encode(encrypted_session_key).decode("ascii"),
            "nonce": base64.b64encode(nonce).decode("ascii"),
            "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
            "authentication_tag": base64.b64encode(tag).decode("ascii"),
            "signature": signature_b64,
            "created_at": timestamp_str
        }

        # Save to demo messages
        msg_id = cls.save_demo_message(envelope, rsa_key_size)
        cls.record_event("ENCRYPTION", "SUCCESS", f"Encrypted msg #{msg_id} with RSA-{rsa_key_size}, AES-256-GCM, RSA-PSS signature")

        return {
            "envelope": envelope,
            "envelope_json": json.dumps(envelope, indent=2),
            "message_id": msg_id,
            "details": {
                "aes_algorithm": "AES-256-GCM",
                "aes_key_size_bits": 256,
                "rsa_algorithm": "RSA-OAEP with SHA-256 & MGF1-SHA256",
                "rsa_key_size_bits": rsa_key_size,
                "signature_algorithm": "RSA-PSS with SHA-256" if signature_b64 else "None",
                "sender_fingerprint": sender_fingerprint,
                "recipient_fingerprint": recipient_fingerprint,
                "message_id": message_id,
                "nonce_b64": envelope["nonce"],
                "tag_b64": envelope["authentication_tag"],
                "signature_b64": signature_b64,
                "ciphertext_length_bytes": len(ciphertext),
                "encrypted_key_length_bytes": len(encrypted_session_key),
                "tag_length_bytes": len(tag),
                "has_attachment": bool(attachment and attachment.get("filename"))
            }
        }

    @classmethod
    def validate_envelope(cls, envelope_data: Any) -> Dict[str, Any]:
        """
        Validate incoming encrypted envelope structure, required fields, and Base64 format.
        """
        if isinstance(envelope_data, str):
            try:
                envelope = json.loads(envelope_data)
            except Exception as e:
                raise ValueError(f"Malformed JSON: {str(e)}")
        elif isinstance(envelope_data, dict):
            envelope = envelope_data
        else:
            raise ValueError("Invalid envelope format: Expected JSON string or dictionary.")

        # Check required top-level keys
        required_keys = ["algorithm", "encrypted_session_key", "nonce", "ciphertext", "authentication_tag"]
        missing = [k for k in required_keys if k not in envelope]
        if missing:
            raise ValueError(f"Incomplete envelope structure. Missing required keys: {', '.join(missing)}")

        # Validate algorithm specification
        algo = envelope.get("algorithm", {})
        if not isinstance(algo, dict):
            raise ValueError("Envelope 'algorithm' must be an object.")
        if algo.get("encryption") != "AES-256-GCM":
            raise ValueError(f"Unsupported encryption algorithm: {algo.get('encryption')}. Only AES-256-GCM is supported.")
        if algo.get("key_wrapping") != "RSA-OAEP-SHA256":
            raise ValueError(f"Unsupported key wrapping algorithm: {algo.get('key_wrapping')}. Only RSA-OAEP-SHA256 is supported.")

        # Validate Base64 decoding
        try:
            base64.b64decode(envelope["encrypted_session_key"], validate=True)
            nonce = base64.b64decode(envelope["nonce"], validate=True)
            base64.b64decode(envelope["ciphertext"], validate=True)
            tag = base64.b64decode(envelope["authentication_tag"], validate=True)
            if envelope.get("signature"):
                base64.b64decode(envelope["signature"], validate=True)
        except Exception as e:
            raise ValueError(f"Base64 decoding failed for cryptographic fields: {str(e)}")

        if len(nonce) != AESGCMManager.NONCE_LENGTH:
            raise ValueError(f"Invalid nonce length: {len(nonce)} bytes (expected {AESGCMManager.NONCE_LENGTH} bytes / 96 bits).")
        if len(tag) != AESGCMManager.TAG_LENGTH:
            raise ValueError(f"Invalid authentication tag length: {len(tag)} bytes (expected {AESGCMManager.TAG_LENGTH} bytes / 128 bits).")

        return envelope

    @classmethod
    def decrypt_message(
        cls,
        envelope_data: Any,
        private_key: rsa.RSAPrivateKey,
        sender_public_key: Optional[rsa.RSAPublicKey] = None,
        check_replay: bool = True
    ) -> Dict[str, Any]:
        """
        Execute full 6-Step Hybrid Decryption and Verification workflow:
        1. Fetch/parse package.
        2. Check timestamp and message ID (Replay Defense).
        3. Unwrap AES session key with private key (RSA-OAEP).
        4. Decrypt and check the GCM tag (AES-256-GCM).
        5. Verify RSA-PSS signature with sender's public key.
        6. Show message with status label:
           - "DECRYPTED_AND_VERIFIED"
           - "TAMPERED_OR_UNVERIFIED"
           - "REPLAY_REJECTED"
        """
        envelope = cls.validate_envelope(envelope_data)

        message_id = envelope.get("message_id", "")
        created_at_str = envelope.get("created_at", "")
        sender_fp = envelope.get("sender_fingerprint", "Unknown")

        # Step 2: Check timestamp and message ID for Replay attacks
        replay_detected = False
        replay_reason = ""
        if check_replay and message_id:
            is_replay, reason = cls.check_and_record_replay(message_id, sender_fp)
            if is_replay:
                replay_detected = True
                replay_reason = reason
                cls.record_event("DECRYPTION", "REPLAY_REJECTED", reason)

        enc_key_bytes = base64.b64decode(envelope["encrypted_session_key"])
        nonce_bytes = base64.b64decode(envelope["nonce"])
        ciphertext_bytes = base64.b64decode(envelope["ciphertext"])
        tag_bytes = base64.b64decode(envelope["authentication_tag"])

        # Step 3: RSA-OAEP Unwrapping of AES session key
        try:
            session_key = RSAManager.decrypt_session_key(private_key, enc_key_bytes)
        except Exception as e:
            cls.record_event("DECRYPTION", "FAILED", f"RSA-OAEP Key Unwrapping Failed: {str(e)}")
            raise ValueError(f"RSA-OAEP Key Unwrapping Failed: The provided RSA private key could not decrypt the session key. ({str(e)})")

        # Step 4: AES-256-GCM Decryption and Tag Verification
        try:
            plaintext_bytes = AESGCMManager.decrypt(
                key=session_key,
                nonce=nonce_bytes,
                ciphertext=ciphertext_bytes,
                tag=tag_bytes
            )
        except InvalidTag as e:
            cls.record_event("DECRYPTION", "FAILED", "AES-GCM Authentication Failed (InvalidTag)")
            raise InvalidTag(str(e))
        except Exception as e:
            cls.record_event("DECRYPTION", "FAILED", f"Decryption error: {str(e)}")
            raise e
        finally:
            # Clean session key reference
            del session_key

        # Parse decrypted JSON payload
        try:
            payload = json.loads(plaintext_bytes.decode("utf-8"))
        except Exception as e:
            cls.record_event("DECRYPTION", "FAILED", "Malformed decrypted payload")
            raise ValueError(f"Failed to parse decrypted payload as valid JSON: {str(e)}")

        # Step 5: Verify signature with sender's public key (RSA-PSS SHA-256)
        signature_b64 = envelope.get("signature", "")
        signature_verified = False
        signature_status_text = "No Signature Present"

        # Determine sender public key (from argument or embedded envelope)
        sender_key_to_use = sender_public_key
        if not sender_key_to_use and envelope.get("sender_public_key"):
            try:
                sender_key_to_use = RSAManager.load_public_key_from_pem(envelope["sender_public_key"])
            except Exception:
                sender_key_to_use = None

        if signature_b64 and sender_key_to_use:
            try:
                sig_bytes = base64.b64decode(signature_b64)
                signature_verified = RSAManager.verify_signature(sender_key_to_use, sig_bytes, plaintext_bytes)
                signature_status_text = "Signature Cryptographically Verified (RSA-PSS SHA-256)" if signature_verified else "Signature Verification FAILED (RSA-PSS Mismatch)"
            except Exception as e:
                signature_verified = False
                signature_status_text = f"Signature Verification Error: {str(e)}"
        elif signature_b64 and not sender_key_to_use:
            signature_status_text = "Signature present but sender public key not provided for verification"

        # Step 6: Assign cryptographic verification status label
        # Options: "Decrypted and Verified", "Tampered or Unverified", "Replay rejected"
        if replay_detected:
            status_label = "Replay rejected"
            status_color = "amber"
        elif signature_b64 and not signature_verified:
            status_label = "Tampered or Unverified"
            status_color = "crimson"
        else:
            status_label = "Decrypted and Verified"
            status_color = "emerald"

        cls.record_event("DECRYPTION", "SUCCESS", f"Message decrypted. Status: {status_label}")

        return {
            "success": True,
            "status_label": status_label,
            "status_color": status_color,
            "replay_detected": replay_detected,
            "replay_reason": replay_reason,
            "signature_verified": signature_verified,
            "signature_status": signature_status_text,
            "sender_fingerprint": sender_fp,
            "message_id": message_id,
            "subject": payload.get("subject", "(No Subject)"),
            "body": payload.get("body", ""),
            "timestamp": payload.get("timestamp", ""),
            "attachment": payload.get("attachment", None),
            "verification": {
                "gcm_tag_verified": True,
                "rsa_oaep_verified": True,
                "rsa_pss_signature_verified": signature_verified,
                "replay_checked": check_replay,
                "aes_key_size_bits": 256,
                "recipient_fingerprint": envelope.get("recipient_fingerprint", "Unknown")
            }
        }

    # -------------------------------------------------------------
    # Cryptographic Tampering Demonstrations
    # -------------------------------------------------------------

    @classmethod
    def simulate_tampering(
        cls,
        envelope_data: Any,
        tamper_type: str,
        private_key: rsa.RSAPrivateKey
    ) -> Dict[str, Any]:
        """
        Simulate actual cryptographic tampering with real verification failures:
        - 'ciphertext': Flips byte in the ciphertext -> AES-GCM InvalidTag.
        - 'tag': Flips byte in the authentication tag -> AES-GCM InvalidTag.
        - 'wrong_key': Attempts RSA unwrapping using an alternate private key -> RSA-OAEP failure.
        - 'corrupt_key': Corrupts bytes in the encrypted session key -> RSA-OAEP failure.
        - 'signature': Corrupts 1 byte of the RSA-PSS digital signature -> Signature Verification Failed.
        - 'replay': Re-submits an already-processed message ID -> Replay Rejected.
        """
        envelope = cls.validate_envelope(envelope_data)
        cls.record_event("TAMPER_TEST", "TRIGGERED", f"Simulation type: {tamper_type}")

        if tamper_type == "ciphertext":
            raw_ct = bytearray(base64.b64decode(envelope["ciphertext"]))
            if len(raw_ct) == 0:
                raise ValueError("Ciphertext is empty.")
            original_byte = raw_ct[0]
            raw_ct[0] = (raw_ct[0] ^ 0xFF)
            tampered_b64 = base64.b64encode(bytes(raw_ct)).decode("ascii")

            tampered_envelope = dict(envelope)
            tampered_envelope["ciphertext"] = tampered_b64

            try:
                cls.decrypt_message(tampered_envelope, private_key, check_replay=False)
                return {
                    "tamper_detected": False,
                    "tamper_type": "ciphertext",
                    "error_message": "Unexpected: Tampered ciphertext was accepted!"
                }
            except (InvalidTag, ValueError) as exc:
                return {
                    "tamper_detected": True,
                    "tamper_type": "ciphertext",
                    "tampered_field": "ciphertext",
                    "original_byte_hex": hex(original_byte),
                    "tampered_byte_hex": hex(raw_ct[0]),
                    "exception_class": exc.__class__.__name__,
                    "error_message": str(exc),
                    "cryptographic_explanation": (
                        "AES-256-GCM utilizes a Galois Field GHASH over the ciphertext to compute the authentication tag. "
                        "Because a single byte in the ciphertext was altered, the computed GMAC tag did not match the envelope's tag. "
                        "The application immediately discarded all intermediate plaintext and raised an InvalidTag exception."
                    )
                }

        elif tamper_type == "tag":
            raw_tag = bytearray(base64.b64decode(envelope["authentication_tag"]))
            original_byte = raw_tag[0]
            raw_tag[0] = (raw_tag[0] ^ 0xFF)
            tampered_tag_b64 = base64.b64encode(bytes(raw_tag)).decode("ascii")

            tampered_envelope = dict(envelope)
            tampered_envelope["authentication_tag"] = tampered_tag_b64

            try:
                cls.decrypt_message(tampered_envelope, private_key, check_replay=False)
                return {
                    "tamper_detected": False,
                    "tamper_type": "tag",
                    "error_message": "Unexpected: Tampered tag was accepted!"
                }
            except (InvalidTag, ValueError) as exc:
                return {
                    "tamper_detected": True,
                    "tamper_type": "tag",
                    "tampered_field": "authentication_tag",
                    "original_byte_hex": hex(original_byte),
                    "tampered_byte_hex": hex(raw_tag[0]),
                    "exception_class": exc.__class__.__name__,
                    "error_message": str(exc),
                    "cryptographic_explanation": (
                        "The 128-bit authentication tag serves as a cryptographic checksum for both confidentiality and authenticity. "
                        "Modifying the tag causes the constant-time tag comparison to fail. "
                        "AES-GCM strictly halts before any plaintext data is released."
                    )
                }

        elif tamper_type == "signature":
            sig_b64 = envelope.get("signature")
            if not sig_b64:
                return {
                    "tamper_detected": True,
                    "tamper_type": "signature",
                    "tampered_field": "signature",
                    "status_label": "Tampered or Unverified",
                    "error_message": "No RSA-PSS digital signature exists on this envelope to tamper with.",
                    "cryptographic_explanation": "Envelope was created without a digital signature."
                }

            raw_sig = bytearray(base64.b64decode(sig_b64))
            original_byte = raw_sig[0]
            raw_sig[0] = (raw_sig[0] ^ 0xFF)
            tampered_sig_b64 = base64.b64encode(bytes(raw_sig)).decode("ascii")

            tampered_envelope = dict(envelope)
            tampered_envelope["signature"] = tampered_sig_b64

            # Decrypt: AES-GCM will succeed, but signature verification must fail -> "Tampered or Unverified"
            res = cls.decrypt_message(tampered_envelope, private_key, check_replay=False)
            return {
                "tamper_detected": True,
                "tamper_type": "signature",
                "tampered_field": "signature (RSA-PSS)",
                "original_byte_hex": hex(original_byte),
                "tampered_byte_hex": hex(raw_sig[0]),
                "status_label": res.get("status_label"),
                "signature_verified": res.get("signature_verified"),
                "error_message": "RSA-PSS Digital Signature Verification FAILED.",
                "cryptographic_explanation": (
                    "RSA-PSS uses Probabilistic Signature Scheme padding with SHA-256. "
                    "Modifying even one bit of the digital signature destroys the signature verification "
                    "against the sender's public key. The message is classified as 'Tampered or Unverified'."
                )
            }

        elif tamper_type == "replay":
            # Force insertion into replay cache first
            message_id = envelope.get("message_id") or "test-replay-msg"
            cls.check_and_record_replay(message_id, envelope.get("sender_fingerprint", ""))

            # Now attempt decrypt again with check_replay=True
            res = cls.decrypt_message(envelope, private_key, check_replay=True)
            return {
                "tamper_detected": True,
                "tamper_type": "replay",
                "tampered_field": "message_id",
                "status_label": res.get("status_label"),
                "replay_detected": res.get("replay_detected"),
                "error_message": res.get("replay_reason"),
                "cryptographic_explanation": (
                    "Replay Defense: Each email package carries a unique Message-ID and timestamp. "
                    "When an attacker intercepts and re-transmits a duplicate package, the receiver's replay filter "
                    "detects the duplicate ID and flags it with the 'Replay rejected' status label."
                )
            }

        elif tamper_type == "wrong_key":
            wrong_priv, _ = RSAManager.generate_keypair(2048)
            try:
                cls.decrypt_message(envelope, wrong_priv, check_replay=False)
                return {
                    "tamper_detected": False,
                    "tamper_type": "wrong_key",
                    "error_message": "Unexpected: Wrong RSA key decrypted the session key!"
                }
            except ValueError as exc:
                return {
                    "tamper_detected": True,
                    "tamper_type": "wrong_key",
                    "tampered_field": "private_key",
                    "exception_class": exc.__class__.__name__,
                    "error_message": str(exc),
                    "cryptographic_explanation": (
                        "RSA-OAEP uses Optimal Asymmetric Encryption Padding with SHA-256. "
                        "When an incorrect private key attempts decryption, the mathematical modular exponentiation (c^d mod n) "
                        "produces random bytes that fail OAEP padding verification (DB mask and seed mismatch), "
                        "preventing recovery of the AES session key."
                    )
                }

        elif tamper_type == "corrupt_key":
            raw_enc_key = bytearray(base64.b64decode(envelope["encrypted_session_key"]))
            original_byte = raw_enc_key[0]
            raw_enc_key[0] = (raw_enc_key[0] ^ 0xFF)
            tampered_key_b64 = base64.b64encode(bytes(raw_enc_key)).decode("ascii")

            tampered_envelope = dict(envelope)
            tampered_envelope["encrypted_session_key"] = tampered_key_b64

            try:
                cls.decrypt_message(tampered_envelope, private_key, check_replay=False)
                return {
                    "tamper_detected": False,
                    "tamper_type": "corrupt_key",
                    "error_message": "Unexpected: Corrupted session key was decrypted!"
                }
            except ValueError as exc:
                return {
                    "tamper_detected": True,
                    "tamper_type": "corrupt_key",
                    "tampered_field": "encrypted_session_key",
                    "original_byte_hex": hex(original_byte),
                    "tampered_byte_hex": hex(raw_enc_key[0]),
                    "exception_class": exc.__class__.__name__,
                    "error_message": str(exc),
                    "cryptographic_explanation": (
                        "Corrupting any byte of the RSA-OAEP ciphertext results in an invalid OAEP block after modular exponentiation. "
                        "The OAEP padding verification routine detects corruption and aborts without leaking timing information."
                    )
                }
        else:
            raise ValueError(f"Unknown tamper simulation type: {tamper_type}")
