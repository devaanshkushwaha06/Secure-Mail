# SecureMail: Secure Email with Hybrid Encryption and Digital Signatures

**Group Name:** Encrypted  
**Group Members:**  
- Devaansh Kushwaha (590012161)  
- Ankita Jugran (590018147)  
- Ziya Suresh Kumar Panchal (590012615)  
- Kunal Bubna (590015215)  

An interactive, academic Cryptography application and web system built with **Python 3**, **Flask**, and the industry-standard **Python `cryptography` library**.

This system implements the complete cryptographic architecture, combining **AES-256-GCM**, **RSA-3072/2048 OAEP**, **RSA-PSS Digital Signatures**, **SHA-256**, **PBKDF2**, and an **SMTP/IMAP Mail Layer** to solve all four fundamental email security vulnerabilities: **Eavesdropping, Tampering, Spoofing, and Repudiation**.

## Demo Video

[Watch the SecureMail demo](https://drive.google.com/file/d/1Jfvq4CqL9B-Gzey9gW7q03Duy6H6E9sO/view?usp=drive_link)

---

## 1. Threat Model & Cryptographic Solutions

| Threat (Why Plain Email Fails) | Attack Scenario | Cryptographic Countermeasure in SecureMail |
| :--- | :--- | :--- |
| **Eavesdropping** | Anyone on the network path can read messages in plain text | **AES-256-GCM** encrypts subject, body, and attachments; session key wrapped with **RSA-OAEP**. |
| **Tampering** | Content can be altered silently in transit | **128-bit GMAC Authentication Tag** verification strictly aborts decryption if even 1 bit changes. |
| **Spoofing** | Anyone can forge the sender address | **RSA-PSS Digital Signature** with SHA-256 signed by the sender's private key. |
| **Repudiation** | Sender can deny sending a message | Cryptographic **RSA-PSS Signature** cannot be generated without the sender's private key. |

---

## 2. Cryptographic Design

- **AES-256-GCM:** Authenticated symmetric encryption (AEAD) with a fresh 256-bit key per message and a fresh 96-bit (12-byte) initialization vector (nonce).
- **RSA-3072 / RSA-2048 OAEP:** Asymmetric key wrapping using Optimal Asymmetric Encryption Padding with SHA-256 and MGF1(SHA-256) to protect ephemeral AES session keys.
- **RSA-PSS Digital Signatures:** Probabilistic Signature Scheme with SHA-256 hashing for mathematical integrity and non-repudiation.
- **SHA-256:** Cryptographic hash function used for payload digest, OAEP padding, MGF1 mask generation, and SubjectPublicKeyInfo fingerprinting.
- **PBKDF2:** Password-Based Key Derivation Function used in PKCS#8 encrypted private key exports to resist dictionary and brute-force guessing.

---

## 3. End-to-End Workflows

### Sending Workflow
```text
[Compose Message M + Attachments]
               │
               ▼
   [Generate Session Key K (256-bit) + 96-bit IV]
               │
               ▼
   [Sign SHA-256(M) with Sender Private Key (RSA-PSS)] ──► Signature
               │
               ▼
   [Encrypt AES-GCM(K, IV, M)] ────────────────────────► Ciphertext C + 128-bit GMAC Tag
               │
               ▼
   [Wrap Session Key: RSA-OAEP(Receiver Public Key, K)] ─► Wrapped Key EK
               │
               ▼
   [Package Package: EK, IV, C, Tag, Signature, Timestamp, Message-ID]
               │
               ▼
   [Dispatch via SMTP / Save to Mail Spool]
```

### Receiving & Verifying Workflow
```text
[Fetch Package via IMAP or JSON File]
               │
               ▼
[Step 1 & 2: Check Message-ID in Replay Cache & Verify Timestamp]
   ├── If Duplicate ID detected ────────► Status: "Replay rejected" (Amber)
   └── If Fresh ───────────────────────► Proceed
               │
               ▼
[Step 3: Unwrap Session Key K with Receiver RSA Private Key via RSA-OAEP]
               │
               ▼
[Step 4: Decrypt & Authenticate Payload with AES-256-GCM using 128-bit Tag]
   ├── If GMAC Tag Mismatch ───────────► Status: "Tampered or Unverified" (Red)
   └── If Authentic ───────────────────► Proceed
               │
               ▼
[Step 5: Verify RSA-PSS Signature against Sender Public Key]
   ├── If Signature Mismatch ──────────► Status: "Tampered or Unverified" (Red)
   └── If Cryptographically Valid ────► Status: "Decrypted and Verified" (Green)
```

---

## 4. Architecture & Directory Structure

```text
Secure Email/
├── app.py                      # Flask web entrypoint, APIs, session key store
├── requirements.txt            # Dependencies (cryptography, flask, pytest)
├── README.md                   # Complete documentation
├── crypto/
│   ├── __init__.py
│   ├── rsa_manager.py          # RSA keygen (2048/3072), RSA-OAEP wrap, RSA-PSS sign/verify, PBKDF2
│   └── aes_gcm.py              # AES-256-GCM key/nonce generation, AEAD encrypt/decrypt, GMAC tag
├── services/
│   ├── __init__.py
│   ├── message_service.py      # 6-step encryption/decryption, replay defense, tamper tests, SQLite
│   └── mail_service.py         # SMTP transmission, IMAP ingestion, MIME packaging, local mail spool
├── templates/
│   ├── base.html               # Cybersecurity navigation & dark theme
│   ├── dashboard.html          # Stats, visual hybrid diagram, active key fingerprint
│   ├── encrypt.html            # Email composer, RSA-PSS signature, optional SMTP dispatch
│   ├── decrypt.html            # Decryptor, integrity verification status badges, interactive Tamper Lab
│   ├── inbox.html              # Mail inbox for SMTP spool & IMAP fetching
│   ├── key_management.html     # RSA key generator (2048/3072-bit), PBKDF2 password export
│   └── algorithms.html         # Educational primer, algorithmic complexity, hybrid efficiency comparison
├── static/
│   ├── css/style.css           # Styling
│   └── js/app.js               # Client AJAX, clipboard, downloads, tamper triggers, inbox handlers
└── tests/
    ├── test_aes_gcm.py         # AES-GCM encryption, decryption, nonce freshness, tags (7 tests)
    ├── test_rsa.py             # RSA keygen, OAEP wrapping, RSA-PSS signatures (10 tests)
    ├── test_hybrid.py          # End-to-end hybrid workflow, envelope integrity (8 tests)
    ├── test_api.py             # Flask route and API integration tests (6 tests)
    └── test_signatures_and_replay.py # Full RSA-PSS, replay defense, and mail service tests (5 tests)
```

---

## 5. Time Complexity & Why Hybrid Wins

### Time Complexity
- **SHA-256 Hashing:** $\mathcal{O}(n)$ — One pass over 512-bit message blocks.
- **AES-GCM Encrypt/Decrypt:** $\mathcal{O}(n)$ — Fixed rounds per 128-bit block with hardware acceleration.
- **PBKDF2:** $\mathcal{O}(p)$ — Intentionally slow iteration count to stop password guessing.
- **RSA Key Generation:** $\approx \mathcal{O}(k^4)$ — Candidate testing with Miller-Rabin primality check.
- **RSA Encrypt / Verify:** $\mathcal{O}(k^2)$ — Small public exponent $e = 65537$ ($\approx 17$ multiplications).
- **RSA Decrypt / Sign:** $\mathcal{O}(k^3)$ — Full modular exponentiation; Chinese Remainder Theorem (CRT) gives $\approx 4\times$ speedup.

### Why Hybrid Architecture Wins
- **Pure RSA Only:** $\mathcal{O}(n \cdot k^2)$ — Every $k$-bit block requires an expensive RSA operation.
- **Hybrid (AES + RSA):** $\mathcal{O}(n + k^3)$ — RSA runs exactly once to wrap the 32-byte key and once to sign the message digest, while AES handles the entire message stream.

---

## 6. Installation & Execution

### Prerequisites
- Python 3.10+ (tested on Python 3.14)
- `pip`

### Step 1: Install Dependencies
```bash
pip install -r requirements.txt
```

### Step 2: Run Automated Tests
```bash
python -m pytest tests/ -v
```
All **36 tests** across AES-GCM, RSA-OAEP, RSA-PSS signatures, Replay defense, Flask APIs, and Mail spool should pass.

### Step 3: Start the Web Application
```bash
python app.py
```
Open your browser and navigate to:
```text
http://127.0.0.1:5000/
```

---

## 7. Interactive Feature Walkthrough

1. **Dashboard (`/`):** Real-time algorithm status, active key fingerprint, replay defense counter, and visual 6-step flow diagram.
2. **Encrypt Message (`/encrypt`):** Compose email, attach text files, select recipient key, digitally sign with active RSA-PSS key, and dispatch over SMTP.
3. **Decrypt Message (`/decrypt`):** Paste or upload JSON envelope, unwrap session key, verify GMAC tag, verify digital signature, and check replay defense. Displays integrity status badges:
   - 🟢 **Decrypted and Verified**
   - 🔴 **Tampered or Unverified**
   - 🟡 **Replay rejected**
4. **Live Tampering Lab (on `/decrypt`):**
   - **Simulate Ciphertext Tampering:** Flips 1 byte of AES ciphertext $\rightarrow$ triggers `InvalidTag`.
   - **Simulate Auth Tag Tampering:** Alters GMAC tag $\rightarrow$ integrity check halts immediately.
   - **Simulate RSA-PSS Signature Tampering:** Corrupts digital signature $\rightarrow$ triggers "Tampered or Unverified".
   - **Simulate Replay Attack:** Re-submits an already-processed Message-ID $\rightarrow$ triggers "Replay rejected".
   - **Simulate Wrong RSA Key:** Decrypts with wrong private key $\rightarrow$ OAEP padding failure.
5. **Mail Inbox (`/inbox`):** View spooled SMTP messages, fetch from IMAP, or configure external mail server credentials.
6. **RSA Key Management (`/key-management`):** Generate 2048/3072-bit keypairs, download public keys, and export private keys protected with PKCS#8 & PBKDF2.
7. **About the Algorithms (`/algorithms`):** Theoretical breakdown of RSA-OAEP, RSA-PSS, AES-256-GCM, time complexity table, and hybrid performance formulas.
