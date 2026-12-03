/**
 * SecureMail Client JavaScript Application
 * Handles UI interactions, API calls, envelope copying/downloading,
 * live encryption/decryption workflows, tamper testing, and SMTP/IMAP mail inbox.
 */

document.addEventListener("DOMContentLoaded", () => {
  initClipboardButtons();
  initEncryptPage();
  initDecryptPage();
  initKeyManagementPage();
  initTamperDemo();
  initInboxPage();
});

// -------------------------------------------------------------
// Clipboard & File Download Helpers
// -------------------------------------------------------------

function initClipboardButtons() {
  document.querySelectorAll("[data-copy-target]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const targetId = btn.getAttribute("data-copy-target");
      const targetEl = document.getElementById(targetId);
      if (!targetEl) return;

      const text = targetEl.value || targetEl.innerText;
      navigator.clipboard.writeText(text).then(() => {
        const originalHtml = btn.innerHTML;
        btn.innerHTML = `<span style="color: var(--emerald);">✓ Copied!</span>`;
        setTimeout(() => {
          btn.innerHTML = originalHtml;
        }, 2000);
      }).catch((err) => {
        alert("Clipboard copy failed: " + err);
      });
    });
  });

  // Generic copy envelope buttons
  document.querySelectorAll(".copy-envelope-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const env = btn.getAttribute("data-envelope");
      if (env) {
        navigator.clipboard.writeText(env).then(() => {
          const original = btn.innerText;
          btn.innerText = "✓ Copied!";
          setTimeout(() => { btn.innerText = original; }, 2000);
        });
      }
    });
  });
}

function downloadFile(filename, content, mimeType = "application/json") {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

// -------------------------------------------------------------
// Encrypt Page Logic
// -------------------------------------------------------------

function initEncryptPage() {
  const encryptForm = document.getElementById("encryptForm");
  if (!encryptForm) return;

  const resultCard = document.getElementById("encryptionResultCard");
  const clearBtn = document.getElementById("clearEncryptBtn");
  const downloadEnvelopeBtn = document.getElementById("downloadEnvelopeBtn");
  const copyEnvelopeBtn = document.getElementById("copyEnvelopeBtn");
  const sendToDecryptBtn = document.getElementById("sendToDecryptBtn");

  // Handle Recipient Key Selection Radio (Session vs Custom/Bob's Key)
  const recipientKeyRadios = document.querySelectorAll("input[name='recipient_key_mode']");
  const customRecipientKeyPanel = document.getElementById("customRecipientKeyPanel");
  const sessionFingerprintBox = document.getElementById("sessionFingerprintBox");
  const recipientPublicKeyTextarea = document.getElementById("recipient_public_key");

  recipientKeyRadios.forEach((radio) => {
    radio.addEventListener("change", () => {
      if (radio.value === "custom") {
        if (customRecipientKeyPanel) customRecipientKeyPanel.style.display = "block";
        if (sessionFingerprintBox) sessionFingerprintBox.style.display = "none";
        if (recipientPublicKeyTextarea) recipientPublicKeyTextarea.focus();
      } else {
        if (customRecipientKeyPanel) customRecipientKeyPanel.style.display = "none";
        if (sessionFingerprintBox) sessionFingerprintBox.style.display = "block";
        if (recipientPublicKeyTextarea) recipientPublicKeyTextarea.value = "";
      }
    });
  });

  let currentEnvelopeJson = null;

  encryptForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const submitBtn = encryptForm.querySelector("button[type='submit']");
    const originalText = submitBtn.innerHTML;
    submitBtn.disabled = true;
    submitBtn.innerHTML = `<span>Signing & Encrypting...</span>`;

    const formData = new FormData(encryptForm);

    try {
      const response = await fetch("/api/message/encrypt", {
        method: "POST",
        body: formData,
      });

      const data = await response.json();

      if (!response.ok) {
        throw new Error(data.error || "Encryption failed.");
      }

      currentEnvelopeJson = data.envelope_json;

      // Populate results
      const resRsaAlgo = document.getElementById("resRsaAlgo");
      if (resRsaAlgo) resRsaAlgo.innerText = data.details.rsa_algorithm;

      const resAesAlgo = document.getElementById("resAesAlgo");
      if (resAesAlgo) resAesAlgo.innerText = `${data.details.aes_algorithm} (${data.details.aes_key_size_bits}-bit Key)`;

      const resSignAlgo = document.getElementById("resSignAlgo");
      if (resSignAlgo) resSignAlgo.innerText = data.details.signature_algorithm || "RSA-PSS with SHA-256";

      const resMsgId = document.getElementById("resMsgId");
      if (resMsgId) resMsgId.innerText = data.details.message_id || "N/A";

      // SMTP Delivery Status
      const smtpBox = document.getElementById("smtpDeliveryBox");
      const smtpLogText = document.getElementById("smtpLogText");
      if (data.mail_delivery && smtpBox && smtpLogText) {
        if (data.mail_delivery.sent_real_smtp) {
          smtpBox.style.background = "rgba(16, 185, 129, 0.15)";
          smtpBox.style.borderLeftColor = "var(--emerald)";
          smtpLogText.innerHTML = `<span style="color: var(--emerald); font-weight: 600;">✓ Delivered over Real SMTP:</span> ${data.mail_delivery.log}`;
        } else if (data.mail_delivery.smtp_error) {
          smtpBox.style.background = "rgba(239, 68, 68, 0.15)";
          smtpBox.style.borderLeftColor = "var(--crimson)";
          smtpLogText.innerHTML = `<span style="color: var(--crimson); font-weight: 600;">⚠️ Real SMTP Failed:</span> ${data.mail_delivery.smtp_error} &bull; <span style="color: var(--text-secondary);">Saved to local spool instead.</span>`;
        } else {
          smtpBox.style.background = "rgba(56, 189, 248, 0.1)";
          smtpBox.style.borderLeftColor = "var(--cyan)";
          smtpLogText.innerText = data.mail_delivery.log;
        }
        smtpBox.style.display = "block";
      } else if (smtpBox) {
        smtpBox.style.display = "none";
      }

      const envelopeOutput = document.getElementById("envelopeOutput");
      if (envelopeOutput) envelopeOutput.value = data.envelope_json;

      if (resultCard) {
        resultCard.style.display = "block";
        resultCard.scrollIntoView({ behavior: "smooth" });
      }
    } catch (err) {
      alert("Encryption Error: " + err.message);
    } finally {
      submitBtn.disabled = false;
      submitBtn.innerHTML = originalText;
    }
  });

  if (clearBtn) {
    clearBtn.addEventListener("click", () => {
      encryptForm.reset();
      if (resultCard) resultCard.style.display = "none";
      currentEnvelopeJson = null;
    });
  }

  if (copyEnvelopeBtn) {
    copyEnvelopeBtn.addEventListener("click", () => {
      if (!currentEnvelopeJson) return;
      navigator.clipboard.writeText(currentEnvelopeJson).then(() => {
        const orig = copyEnvelopeBtn.innerText;
        copyEnvelopeBtn.innerText = "✓ Copied!";
        setTimeout(() => { copyEnvelopeBtn.innerText = orig; }, 2000);
      });
    });
  }

  if (downloadEnvelopeBtn) {
    downloadEnvelopeBtn.addEventListener("click", () => {
      if (!currentEnvelopeJson) return;
      const filename = `securemail_envelope_${new Date().toISOString().replace(/[:.]/g, "-")}.json`;
      downloadFile(filename, currentEnvelopeJson, "application/json");
    });
  }

  if (sendToDecryptBtn) {
    sendToDecryptBtn.addEventListener("click", () => {
      if (!currentEnvelopeJson) return;
      sessionStorage.setItem("securemail_active_envelope", currentEnvelopeJson);
      window.location.href = "/decrypt";
    });
  }
}

// -------------------------------------------------------------
// Decrypt Page Logic
// -------------------------------------------------------------

function initDecryptPage() {
  const decryptForm = document.getElementById("decryptForm");
  if (!decryptForm) return;

  const envelopeInput = document.getElementById("envelopeInput");
  const envelopeFileInput = document.getElementById("envelopeFileInput");
  const resultCard = document.getElementById("decryptionResultCard");
  const errorAlert = document.getElementById("decryptErrorAlert");

  // Check if envelope passed from Encrypt page, Inbox, or URL query
  const storedEnvelope = sessionStorage.getItem("securemail_active_envelope");
  if (storedEnvelope && envelopeInput) {
    envelopeInput.value = storedEnvelope;
    sessionStorage.removeItem("securemail_active_envelope");
  }

  const urlParams = new URLSearchParams(window.location.search);
  const loadId = urlParams.get("load_id");
  if (loadId && envelopeInput) {
    fetch(`/api/message/${loadId}`)
      .then((res) => res.json())
      .then((data) => {
        if (data.envelope_json) {
          envelopeInput.value = data.envelope_json;
        }
      })
      .catch(() => {});
  }

  // Handle Envelope File Upload
  if (envelopeFileInput) {
    envelopeFileInput.addEventListener("change", (e) => {
      const file = e.target.files[0];
      if (!file) return;
      const reader = new FileReader();
      reader.onload = (event) => {
        envelopeInput.value = event.target.result;
      };
      reader.readAsText(file);
    });
  }

  // Handle Key Selection Radio
  const keyTypeRadios = document.querySelectorAll("input[name='key_source']");
  const customKeyPanel = document.getElementById("customKeyPanel");
  keyTypeRadios.forEach((radio) => {
    radio.addEventListener("change", () => {
      if (customKeyPanel) {
        customKeyPanel.style.display = radio.value === "custom" ? "block" : "none";
      }
    });
  });

  decryptForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (errorAlert) errorAlert.style.display = "none";
    if (resultCard) resultCard.style.display = "none";

    const submitBtn = decryptForm.querySelector("button[type='submit']");
    const originalText = submitBtn.innerHTML;
    submitBtn.disabled = true;
    submitBtn.innerHTML = `<span>Decrypting & Authenticating...</span>`;

    const rawEnvelope = envelopeInput.value.trim();
    if (!rawEnvelope) {
      alert("Please provide an encrypted envelope JSON.");
      submitBtn.disabled = false;
      submitBtn.innerHTML = originalText;
      return;
    }

    const keySource = document.querySelector("input[name='key_source']:checked")?.value || "session";
    let customPem = "";
    let customPassword = "";

    if (keySource === "custom") {
      customPem = document.getElementById("customPrivKeyPem")?.value || "";
      customPassword = document.getElementById("customPrivKeyPassword")?.value || "";
    }

    const checkReplay = document.getElementById("checkReplayCheckbox") ? document.getElementById("checkReplayCheckbox").checked : true;

    try {
      const response = await fetch("/api/message/decrypt", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          envelope: rawEnvelope,
          private_key_pem: customPem,
          password: customPassword,
          check_replay: checkReplay
        }),
      });

      const data = await response.json();

      if (!response.ok) {
        showDecryptError(data.error || "Decryption failed.", data.details || data.security_note || "");
        return;
      }

      // Populate Verification Status Label Badge
      const statusBadge = document.getElementById("pptStatusBadge");
      if (statusBadge) {
        statusBadge.innerText = data.status_label || "Decrypted and Verified";
        if (data.status_color === "crimson" || data.status_label.includes("Tampered")) {
          statusBadge.className = "badge badge-crimson";
        } else if (data.status_color === "amber" || data.status_label.includes("Replay")) {
          statusBadge.className = "badge badge-amber";
        } else {
          statusBadge.className = "badge badge-emerald";
        }
      }

      // Verification details
      const gmacStatus = document.getElementById("decGmacStatus");
      if (gmacStatus) {
        gmacStatus.innerHTML = "&#10003; 128-bit GMAC Tag Verified";
        gmacStatus.style.color = "var(--emerald)";
      }

      const sigStatus = document.getElementById("decSignatureStatus");
      if (sigStatus) {
        if (data.signature_verified) {
          sigStatus.innerHTML = "&#10003; RSA-PSS Verified";
          sigStatus.style.color = "var(--emerald)";
        } else {
          sigStatus.innerHTML = "&#10007; Unverified / Mismatch";
          sigStatus.style.color = "var(--crimson)";
        }
      }

      const senderFpEl = document.getElementById("decSenderFingerprint");
      if (senderFpEl) senderFpEl.innerText = data.sender_fingerprint || "Unknown";

      const decMsgId = document.getElementById("decMsgId");
      if (decMsgId) decMsgId.innerText = data.message_id || "N/A";

      document.getElementById("decSubject").innerText = data.subject || "(No Subject)";
      document.getElementById("decTimestamp").innerText = data.timestamp ? new Date(data.timestamp).toLocaleString() : "N/A";
      document.getElementById("decBody").innerText = data.body || "(Empty message body)";

      // Attachment handling
      const attachmentContainer = document.getElementById("decAttachmentBox");
      if (data.attachment && data.attachment.filename) {
        attachmentContainer.style.display = "block";
        document.getElementById("decAttachmentName").innerText = data.attachment.filename;
        const dlBtn = document.getElementById("downloadDecAttachmentBtn");
        dlBtn.onclick = () => {
          downloadFile(data.attachment.filename, data.attachment.content, "text/plain");
        };
      } else {
        attachmentContainer.style.display = "none";
      }

      if (resultCard) {
        resultCard.style.display = "block";
        resultCard.scrollIntoView({ behavior: "smooth" });
      }
    } catch (err) {
      showDecryptError("Network or Server Error", err.message);
    } finally {
      submitBtn.disabled = false;
      submitBtn.innerHTML = originalText;
    }
  });

  function showDecryptError(title, details) {
    if (!errorAlert) return;
    document.getElementById("errorTitle").innerText = title;
    document.getElementById("errorDetails").innerText = details;
    errorAlert.style.display = "flex";
    errorAlert.scrollIntoView({ behavior: "smooth" });
  }
}

// -------------------------------------------------------------
// Tampering Demonstration Logic (Expanded)
// -------------------------------------------------------------

function initTamperDemo() {
  const tamperBtns = document.querySelectorAll("[data-tamper-type]");
  const tamperResultBox = document.getElementById("tamperResultBox");
  if (!tamperBtns.length) return;

  tamperBtns.forEach((btn) => {
    btn.addEventListener("click", async () => {
      const tamperType = btn.getAttribute("data-tamper-type");
      const envelopeInput = document.getElementById("envelopeInput");
      const rawEnvelope = envelopeInput ? envelopeInput.value.trim() : "";

      if (!rawEnvelope) {
        alert("Please load or paste an encrypted envelope in the input box above first.");
        return;
      }

      const origHtml = btn.innerHTML;
      btn.disabled = true;
      btn.innerHTML = `<span>Simulating ${tamperType}...</span>`;

      try {
        const response = await fetch("/api/message/simulate-tampering", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            envelope: rawEnvelope,
            tamper_type: tamperType,
          }),
        });

        const data = await response.json();

        if (tamperResultBox) {
          tamperResultBox.style.display = "block";
          const statusBadge = document.getElementById("tamperStatusBadge");
          if (data.status_label) {
            statusBadge.innerText = `STATUS: ${data.status_label.toUpperCase()}`;
            statusBadge.className = data.status_label.includes("Replay") ? "badge badge-amber" : "badge badge-crimson";
          } else {
            statusBadge.innerText = data.tamper_detected ? "ATTACK DETECTED & HALTED" : "UNEXPECTED ACCEPT";
            statusBadge.className = data.tamper_detected ? "badge badge-crimson" : "badge badge-emerald";
          }

          document.getElementById("tamperExceptionName").innerText = data.exception_class || "VerificationFailure";
          document.getElementById("tamperFieldAltered").innerText = data.tampered_field || tamperType;

          const byteInfoEl = document.getElementById("tamperByteInfo");
          if (data.original_byte_hex && data.tampered_byte_hex) {
            byteInfoEl.innerText = `Original byte: ${data.original_byte_hex} → Tampered byte: ${data.tampered_byte_hex}`;
            byteInfoEl.style.display = "block";
          } else {
            byteInfoEl.style.display = "none";
          }

          document.getElementById("tamperErrorMsg").innerText = data.error_message || "";
          document.getElementById("tamperCryptoExplanation").innerText = data.cryptographic_explanation || "";

          tamperResultBox.scrollIntoView({ behavior: "smooth" });
        }
      } catch (err) {
        alert("Tamper simulation error: " + err.message);
      } finally {
        btn.disabled = false;
        btn.innerHTML = origHtml;
      }
    });
  });
}

// -------------------------------------------------------------
// Mail Inbox Page Logic (SMTP / IMAP)
// -------------------------------------------------------------

function initInboxPage() {
  const fetchImapBtn = document.getElementById("fetchImapBtn");
  const notificationBar = document.getElementById("imapNotification");
  const toggleConfigBtn = document.getElementById("toggleMailConfigBtn");
  const configPanel = document.getElementById("mailConfigPanel");
  const mailConfigForm = document.getElementById("mailConfigForm");

  if (fetchImapBtn) {
    fetchImapBtn.addEventListener("click", async () => {
      fetchImapBtn.disabled = true;
      fetchImapBtn.innerText = "Fetching...";

      try {
        const response = await fetch("/api/mail/fetch-imap", { method: "POST" });
        const data = await response.json();

        if (notificationBar) {
          notificationBar.style.display = "block";
          notificationBar.innerText = data.note || data.error || `Retrieved ${data.count} messages.`;
          notificationBar.className = data.error ? "alert alert-danger" : "alert alert-info";
        }

        setTimeout(() => {
          window.location.reload();
        }, 1500);
      } catch (err) {
        alert("IMAP error: " + err.message);
        fetchImapBtn.disabled = false;
        fetchImapBtn.innerText = "Fetch via IMAP";
      }
    });
  }

  if (toggleConfigBtn && configPanel) {
    toggleConfigBtn.addEventListener("click", () => {
      configPanel.style.display = configPanel.style.display === "none" ? "block" : "none";
    });
  }

  if (mailConfigForm) {
    mailConfigForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const payload = {
        smtp_host: document.getElementById("smtpHost").value,
        smtp_port: parseInt(document.getElementById("smtpPort").value) || 587,
        smtp_user: document.getElementById("smtpUser").value,
        smtp_pass: document.getElementById("smtpPass").value,
        imap_host: document.getElementById("imapHost").value,
        imap_port: parseInt(document.getElementById("imapPort").value) || 993,
        imap_user: document.getElementById("imapUser").value,
        imap_pass: document.getElementById("imapPass").value,
      };

      try {
        const res = await fetch("/api/mail/config", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
        const data = await res.json();
        alert(data.message || "Settings updated.");
        if (configPanel) configPanel.style.display = "none";
      } catch (err) {
        alert("Failed to save mail settings: " + err.message);
      }
    });
  }

  // Load message from inbox into decryptor
  document.querySelectorAll(".load-to-decrypt-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const envelopeJson = btn.getAttribute("data-envelope");
      if (envelopeJson) {
        sessionStorage.setItem("securemail_active_envelope", envelopeJson);
        window.location.href = "/decrypt";
      }
    });
  });

  // Delete individual spooled message
  document.querySelectorAll(".delete-mail-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const msgId = btn.getAttribute("data-msg-id");
      if (!msgId) return;
      if (!confirm("Delete this encrypted email from the mail spool?")) return;

      try {
        const res = await fetch(`/api/mail/delete/${msgId}`, { method: "POST" });
        const data = await res.json();
        if (res.ok) {
          window.location.reload();
        } else {
          alert("Error deleting message: " + (data.error || "Failed"));
        }
      } catch (err) {
        alert("Network error: " + err.message);
      }
    });
  });

  // Clear entire mail spool
  const clearAllInboxBtn = document.getElementById("clearAllInboxBtn");
  if (clearAllInboxBtn) {
    clearAllInboxBtn.addEventListener("click", async () => {
      if (!confirm("Are you sure you want to delete ALL messages from the mail spool? This cannot be undone.")) return;

      try {
        const res = await fetch("/api/mail/clear", { method: "POST" });
        const data = await res.json();
        if (res.ok) {
          window.location.reload();
        } else {
          alert("Error: " + (data.error || "Failed to clear spool"));
        }
      } catch (err) {
        alert("Network error: " + err.message);
      }
    });
  }
}

// -------------------------------------------------------------
// RSA Key Management Logic & Password Security
// -------------------------------------------------------------

function validatePasswordStrength(password) {
  if (!password || password.length < 8) {
    return "Password must be at least 8 characters long.";
  }
  if (!/[A-Z]/.test(password)) {
    return "Password must contain at least one uppercase letter (A-Z).";
  }
  if (!/[a-z]/.test(password)) {
    return "Password must contain at least one lowercase letter (a-z).";
  }
  if (!/[0-9]/.test(password)) {
    return "Password must contain at least one number (0-9).";
  }
  if (!/[!@#$%^&*(),.?":{}|<>\-_=+]/.test(password)) {
    return "Password must contain at least one special character (!@#$%^&*...).";
  }
  return null;
}

function initKeyManagementPage() {
  const generateKeyForm = document.getElementById("generateKeyForm");
  if (!generateKeyForm) return;

  const genPasswordInput = document.getElementById("genPassword");
  if (genPasswordInput) {
    genPasswordInput.addEventListener("input", () => {
      const val = genPasswordInput.value;
      const updateReq = (id, valid) => {
        const el = document.getElementById(id);
        if (!el) return;
        const icon = el.querySelector(".req-icon");
        if (valid) {
          el.style.color = "var(--emerald)";
          if (icon) icon.innerText = "✓";
        } else {
          el.style.color = "var(--text-muted)";
          if (icon) icon.innerText = "○";
        }
      };

      updateReq("req-len", val.length >= 8);
      updateReq("req-upper", /[A-Z]/.test(val));
      updateReq("req-lower", /[a-z]/.test(val));
      updateReq("req-num", /[0-9]/.test(val));
      updateReq("req-special", /[!@#$%^&*(),.?":{}|<>\-_=+]/.test(val));
    });
  }

  generateKeyForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const keySize = document.querySelector("input[name='key_size']:checked")?.value || 2048;
    const password = document.getElementById("genPassword")?.value || "";

    const pwdErr = validatePasswordStrength(password);
    if (pwdErr) {
      alert("Password does not meet security requirements:\n\n• " + pwdErr + "\n\nRequired: Min 8 chars, uppercase (A-Z), lowercase (a-z), number (0-9), and special character (!@#$).");
      document.getElementById("genPassword")?.focus();
      return;
    }

    if (!confirm(`Generate a new RSA-${keySize} key pair and download both timestamped backup files?`)) {
      return;
    }

    const btn = generateKeyForm.querySelector("button[type='submit']");
    const origText = btn.innerHTML;
    btn.disabled = true;
    btn.innerHTML = `<span>Generating & Encrypting...</span>`;

    try {
      const response = await fetch("/api/key/generate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ key_size: parseInt(keySize), password: password }),
      });

      const data = await response.json();
      if (!response.ok) throw new Error(data.error || "Key generation failed.");

      // Formulate matching datetime string: YYYY-MM-DD_HH-mm
      const now = new Date();
      const pad = (n) => String(n).padStart(2, "0");
      const dateStr = `${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())}_${pad(now.getHours())}-${pad(now.getMinutes())}`;

      // 1. Download Public Key
      downloadFile(`securemail_public_key_${dateStr}.pem`, data.public_key_pem, "application/x-pem-file");

      // 2. Download Encrypted Private Key (delayed slightly so browser allows dual download)
      setTimeout(() => {
        downloadFile(`securemail_private_key_${dateStr}.pem`, data.encrypted_private_key_pem, "application/x-pem-file");
      }, 350);

      document.getElementById("displayRsaKeySize").innerText = `${data.key_size}-bit RSA`;
      document.getElementById("displayFingerprint").innerText = data.fingerprint;
      document.getElementById("displayPublicPem").innerText = data.public_key_pem;

      const badge = document.getElementById("keyStatusBadge");
      if (badge) {
        badge.className = "badge badge-emerald";
        badge.innerText = "Active & Ready";
      }

      document.getElementById("genPassword").value = "";

      alert(`✓ RSA-${data.key_size} Keypair generated successfully!\n\nBoth matching files were automatically downloaded with matching timestamps:\n• securemail_public_key_${dateStr}.pem\n• securemail_private_key_${dateStr}.pem\n\nYour key is also saved on this computer and ready for use.`);
    } catch (err) {
      alert("Error: " + err.message);
    } finally {
      btn.disabled = false;
      btn.innerHTML = origText;
    }
  });

  // Unlock Saved Persistent Session
  const unlockKeyForm = document.getElementById("unlockKeyForm");
  if (unlockKeyForm) {
    unlockKeyForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const pwd = document.getElementById("unlockPassword")?.value || "";
      if (!pwd) return;

      const btn = unlockKeyForm.querySelector("button[type='submit']");
      const origText = btn.innerHTML;
      btn.disabled = true;
      btn.innerHTML = `<span>Unlocking...</span>`;

      try {
        const response = await fetch("/api/key/unlock", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ password: pwd }),
        });
        const data = await response.json();
        if (!response.ok) throw new Error(data.error || "Unlock failed.");

        alert("✓ " + data.message);
        window.location.reload();
      } catch (err) {
        alert("Unlock Error: " + err.message);
      } finally {
        btn.disabled = false;
        btn.innerHTML = origText;
      }
    });
  }

  const exportPrivForm = document.getElementById("exportPrivateKeyForm");
  if (exportPrivForm) {
    exportPrivForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const pwd = document.getElementById("exportPassword").value;
      const pwdErr = validatePasswordStrength(pwd);
      if (pwdErr) {
        alert("Password does not meet security requirements:\n\n• " + pwdErr + "\n\nRequired: Min 8 chars, uppercase (A-Z), lowercase (a-z), number (0-9), and special character (!@#$).");
        return;
      }

      try {
        const response = await fetch("/api/key/download-private", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ password: pwd }),
        });

        if (!response.ok) {
          const errData = await response.json();
          throw new Error(errData.error || "Export failed.");
        }

        const blob = await response.blob();
        const now = new Date();
        const pad = (n) => String(n).padStart(2, "0");
        const dateStr = `${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())}_${pad(now.getHours())}-${pad(now.getMinutes())}`;

        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = `securemail_private_key_${dateStr}.pem`;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);

        document.getElementById("exportPassword").value = "";
        alert("Protected private key PEM downloaded successfully. Keep your password safe!");
      } catch (err) {
        alert("Export error: " + err.message);
      }
    });
  }

  const importPrivForm = document.getElementById("importPrivateKeyForm");
  if (importPrivForm) {
    importPrivForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const formData = new FormData(importPrivForm);

      try {
        const response = await fetch("/api/key/import", {
          method: "POST",
          body: formData,
        });

        const data = await response.json();
        if (!response.ok) throw new Error(data.error || "Import failed.");

        alert(data.message);
        window.location.reload();
      } catch (err) {
        alert("Import Error: " + err.message);
      }
    });
  }
}
