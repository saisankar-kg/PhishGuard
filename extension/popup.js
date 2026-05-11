"use strict";

const BACKEND = "http://127.0.0.1:5000";

// ─── DOM refs ───────────────────────────────────────────────
const urlDisplay   = document.getElementById("url-display");
const scanBtn      = document.getElementById("scan-btn");
const resultCard   = document.getElementById("result-card");
const verdictBadge = document.getElementById("verdict-badge");
const scoreValue   = document.getElementById("score-value");
const scoreRing    = document.getElementById("score-ring");
const reasonsList  = document.getElementById("reasons-list");
const reasonsEmpty = document.getElementById("reasons-empty");
const errorBox     = document.getElementById("error-box");
const errorMsg     = document.getElementById("error-msg");
const loading      = document.getElementById("loading");

let currentUrl = "";

// ─── Helpers ─────────────────────────────────────────────────

function showError(msg) {
  errorBox.classList.remove("hidden");
  errorMsg.textContent = msg;
  loading.classList.add("hidden");
  resultCard.classList.add("hidden");
}

function showLoading(on) {
  loading.classList.toggle("hidden", !on);
}

function resetResult() {
  resultCard.classList.add("hidden");
  errorBox.classList.add("hidden");
}

function isScannableUrl(url) {
  // Only scan http/https pages — not chrome://, about:, etc.
  return url && (url.startsWith("http://") || url.startsWith("https://"));
}

// ─── Render result ───────────────────────────────────────────

function renderResult(data) {
  const { score, label, reasons } = data;

  // Verdict badge
  verdictBadge.textContent = label.charAt(0).toUpperCase() + label.slice(1);
  verdictBadge.className = `verdict-badge verdict-${label}`;

  // Score
  scoreValue.textContent = score;
  scoreValue.className = `score-value score-${label}`;

  // Reasons
  reasonsList.innerHTML = "";
  if (reasons && reasons.length > 0) {
    reasonsEmpty.classList.add("hidden");
    reasonsList.classList.remove("hidden");
    reasons.forEach((r) => {
      const li = document.createElement("li");
      li.textContent = r;
      li.className = label === "phishing" ? "reason-phishing"
                   : label === "safe"     ? "reason-safe"
                   : "";
      reasonsList.appendChild(li);
    });
  } else {
    reasonsList.classList.add("hidden");
    reasonsEmpty.classList.remove("hidden");
  }

  resultCard.classList.remove("hidden");
}

// ─── Backend health check ────────────────────────────────────

async function checkBackend() {
  try {
    const res = await fetch(`${BACKEND}/ping`, { method: "GET" });
    return res.ok;
  } catch {
    return false;
  }
}

// ─── Main scan ───────────────────────────────────────────────

async function scanUrl(url) {
  resetResult();
  showLoading(true);
  scanBtn.disabled = true;

  // Verify backend is reachable first
  const backendUp = await checkBackend();
  if (!backendUp) {
    showError(
      "⚠️ Cannot reach PhishGuard backend at 127.0.0.1:5000.\n" +
      "Make sure the Flask server is running:\n" +
      "  python app.py"
    );
    scanBtn.disabled = false;
    return;
  }

  try {
    const res = await fetch(`${BACKEND}/predict`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    });

    const data = await res.json();

    if (!res.ok || data.error) {
      showError(`Backend error: ${data.error || res.statusText}`);
    } else {
      showLoading(false);
      renderResult(data);
    }
  } catch (err) {
    showError(`Request failed: ${err.message}`);
  } finally {
    showLoading(false);
    scanBtn.disabled = false;
  }
}

// ─── Init ────────────────────────────────────────────────────

async function init() {
  // Get the active tab's URL
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });

  if (!tab || !tab.url) {
    urlDisplay.textContent = "No active tab found";
    scanBtn.disabled = true;
    return;
  }

  currentUrl = tab.url;

  // Truncate for display (preserve scheme + domain)
  urlDisplay.textContent =
    currentUrl.length > 60
      ? currentUrl.slice(0, 57) + "…"
      : currentUrl;

  if (!isScannableUrl(currentUrl)) {
    scanBtn.disabled = true;
    showError("This page can't be scanned (not an HTTP/HTTPS URL).");
    return;
  }

  // Wire up scan button
  scanBtn.addEventListener("click", () => scanUrl(currentUrl));
}

document.addEventListener("DOMContentLoaded", init);
