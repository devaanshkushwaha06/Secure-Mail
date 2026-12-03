"""
Integration tests for Flask application routes and API endpoints.
"""

import json
import pytest
from app import app


@pytest.fixture
def client():
    app.config["TESTING"] = True
    with app.test_client() as client:
        yield client


def test_page_routes_status_200(client):
    """Verify all 6 main pages render with 200 OK."""
    pages = ["/", "/encrypt", "/decrypt", "/inbox", "/key-management", "/algorithms"]
    for page in pages:
        res = client.get(page)
        assert res.status_code == 200, f"Page {page} returned {res.status_code}"


def test_api_key_generation(client):
    """Verify API endpoint for generating 2048 and 3072 bit keys."""
    # 2048-bit
    res = client.post("/api/key/generate", json={"key_size": 2048})
    assert res.status_code == 200
    data = res.get_json()
    assert data["key_size"] == 2048
    assert "-----BEGIN PUBLIC KEY-----" in data["public_key_pem"]
    assert data["fingerprint"].startswith("SHA256:")

    # 3072-bit
    res3 = client.post("/api/key/generate", json={"key_size": 3072})
    assert res3.status_code == 200
    assert res3.get_json()["key_size"] == 3072


def test_api_key_downloads(client):
    """Verify downloading public key and password-protected private key."""
    # Public key download
    pub_res = client.get("/api/key/download-public")
    assert pub_res.status_code == 200
    assert b"BEGIN PUBLIC KEY" in pub_res.data

    # Private key download without password -> rejected
    priv_fail = client.post("/api/key/download-private", json={})
    assert priv_fail.status_code == 400

    # Private key download with password -> 200 OK
    priv_ok = client.post("/api/key/download-private", json={"password": "ValidStrongPassword123!"})
    assert priv_ok.status_code == 200
    assert b"BEGIN ENCRYPTED PRIVATE KEY" in priv_ok.data or b"BEGIN PRIVATE KEY" in priv_ok.data


def test_password_strength_enforcement(client):
    """Verify that weak passwords are systematically rejected with 400 Bad Request."""
    # Length < 8
    res = client.post("/api/key/generate", json={"key_size": 2048, "password": "Sh1!"})
    assert res.status_code == 400
    assert "at least 8 characters" in res.get_json()["error"]

    # Missing uppercase
    res = client.post("/api/key/generate", json={"key_size": 2048, "password": "weakpassword123!"})
    assert res.status_code == 400
    assert "uppercase" in res.get_json()["error"]

    # Missing lowercase
    res = client.post("/api/key/generate", json={"key_size": 2048, "password": "WEAKPASSWORD123!"})
    assert res.status_code == 400
    assert "lowercase" in res.get_json()["error"]

    # Missing number
    res = client.post("/api/key/generate", json={"key_size": 2048, "password": "WeakPassword!@#"})
    assert res.status_code == 400
    assert "number" in res.get_json()["error"]

    # Missing special character
    res = client.post("/api/key/generate", json={"key_size": 2048, "password": "WeakPassword123"})
    assert res.status_code == 400
    assert "special character" in res.get_json()["error"]

    # Valid strong password -> accepted
    res = client.post("/api/key/generate", json={"key_size": 2048, "password": "StrongSecPassword#2026"})
    assert res.status_code == 200
    assert res.get_json()["success"] is True


def test_api_encrypt_and_decrypt_flow(client):
    """Verify end-to-end API encryption and decryption."""
    # Encrypt
    encrypt_res = client.post("/api/message/encrypt", json={
        "subject": "Top Secret Briefing",
        "body": "Payload contents for integration testing.",
        "attachment": {"filename": "memo.txt", "content": "Attachment secret memo"}
    })
    assert encrypt_res.status_code == 200
    enc_data = encrypt_res.get_json()
    assert "envelope" in enc_data
    assert enc_data["details"]["aes_algorithm"] == "AES-256-GCM"

    # Decrypt
    decrypt_res = client.post("/api/message/decrypt", json={
        "envelope": enc_data["envelope"]
    })
    assert decrypt_res.status_code == 200
    dec_data = decrypt_res.get_json()
    assert dec_data["subject"] == "Top Secret Briefing"
    assert dec_data["body"] == "Payload contents for integration testing."
    assert dec_data["attachment"]["filename"] == "memo.txt"
    assert dec_data["verification"]["gcm_tag_verified"] is True


def test_api_simulate_tampering(client):
    """Verify tampering simulation endpoint."""
    encrypt_res = client.post("/api/message/encrypt", json={
        "subject": "Tamper Test Subject",
        "body": "Tamper Test Body"
    })
    envelope = encrypt_res.get_json()["envelope"]

    # Ciphertext tampering
    t_res = client.post("/api/message/simulate-tampering", json={
        "envelope": envelope,
        "tamper_type": "ciphertext"
    })
    assert t_res.status_code == 200
    t_data = t_res.get_json()
    assert t_data["tamper_detected"] is True
    assert t_data["tamper_type"] == "ciphertext"
    assert "Galois Field" in t_data["cryptographic_explanation"]

    # Tag tampering
    tag_res = client.post("/api/message/simulate-tampering", json={
        "envelope": envelope,
        "tamper_type": "tag"
    })
    assert tag_res.status_code == 200
    assert tag_res.get_json()["tamper_detected"] is True

    # Wrong key
    key_res = client.post("/api/message/simulate-tampering", json={
        "envelope": envelope,
        "tamper_type": "wrong_key"
    })
    assert key_res.status_code == 200
    assert key_res.get_json()["tamper_detected"] is True

    # Signature tampering simulation
    sig_res = client.post("/api/message/simulate-tampering", json={
        "envelope": envelope,
        "tamper_type": "signature"
    })
    assert sig_res.status_code == 200
    assert sig_res.get_json()["tamper_detected"] is True
    assert sig_res.get_json()["status_label"] == "Tampered or Unverified"

    # Replay simulation
    rep_res = client.post("/api/message/simulate-tampering", json={
        "envelope": envelope,
        "tamper_type": "replay"
    })
    assert rep_res.status_code == 200
    assert rep_res.get_json()["tamper_detected"] is True
    assert rep_res.get_json()["status_label"] == "Replay rejected"


def test_api_mail_endpoints(client):
    """Verify mail spool, delete, clear, and inbox APIs."""
    inbox_res = client.get("/api/mail/inbox")
    assert inbox_res.status_code == 200
    assert "messages" in inbox_res.get_json()

    # Get mail config
    cfg_res = client.get("/api/mail/config")
    assert cfg_res.status_code == 200
    assert "smtp_host" in cfg_res.get_json()

    # Test mail delete non-existent ID
    del_res = client.post("/api/mail/delete/999999")
    assert del_res.status_code == 404

    # Test clear spool
    clear_res = client.post("/api/mail/clear")
    assert clear_res.status_code == 200
    assert clear_res.get_json()["success"] is True

