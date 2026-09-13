/**
 * ShieldLens AI - Popup Dashboard Controller
 * Connects UI elements to Chrome storage and background service worker.
 */

document.addEventListener("DOMContentLoaded", async () => {
  const protectionToggle = document.getElementById("protection-toggle");
  const statusBanner = document.getElementById("status-banner");
  const statusText = document.getElementById("status-text");
  
  const statScanned = document.getElementById("stat-scanned");
  const statThreats = document.getElementById("stat-threats");
  const statSafe = document.getElementById("stat-safe");

  const vtStatusPill = document.getElementById("vt-status-pill");
  const vtQuotaText = document.getElementById("vt-quota-text");
  const vtProgressFill = document.getElementById("vt-progress-fill");
  const vtKeySection = document.getElementById("vt-key-section");
  const vtApiKeyInput = document.getElementById("vt-api-key-input");
  const btnSaveKey = document.getElementById("btn-save-key");

  const threatsList = document.getElementById("threats-list");
  const currentTabCount = document.getElementById("current-tab-count");
  const emptyThreats = document.getElementById("empty-threats");

  const btnRescan = document.getElementById("btn-rescan");
  const btnOptions = document.getElementById("btn-options");

  // 1. Load Initial State from Chrome Storage
  async function loadDashboardData() {
    const data = await chrome.storage.local.get([
      "protectionEnabled",
      "stats",
      "virusTotalApiKey",
      "virusTotalQuota"
    ]);

    // Protection State
    const isEnabled = data.protectionEnabled !== false;
    protectionToggle.checked = isEnabled;
    updateStatusBanner(isEnabled);

    // Global Telemetry Counters
    const stats = data.stats || { scannedMessages: 0, threatsBlocked: 0, safeVerified: 0 };
    statScanned.textContent = formatNumber(stats.scannedMessages);
    statThreats.textContent = formatNumber(stats.threatsBlocked);
    statSafe.textContent = formatNumber(stats.safeVerified);

    // VirusTotal State & Quota
    const hasKey = Boolean((data.virusTotalApiKey || "").trim());
    const quota = data.virusTotalQuota || { usedToday: 0, maxPerDay: 500 };
    const pct = Math.min(100, Math.round((quota.usedToday / quota.maxPerDay) * 100));

    if (hasKey) {
      vtStatusPill.textContent = "VT Connected";
      vtStatusPill.classList.add("connected");
      vtKeySection.style.display = "none";
    } else {
      vtStatusPill.textContent = "Offline Engine";
      vtStatusPill.classList.remove("connected");
      vtKeySection.style.display = "flex";
    }

    vtQuotaText.textContent = `${quota.usedToday} / ${quota.maxPerDay} Used`;
    vtProgressFill.style.width = `${pct}%`;
    if (pct > 80) {
      vtProgressFill.style.background = "#EF4444";
    } else {
      vtProgressFill.style.background = "linear-gradient(90deg, #3B82F6 0%, #06B6D4 100%)";
    }

    // 2. Fetch Active Tab Threats
    loadActiveTabThreats();
  }

  // Update Status Banner UI
  function updateStatusBanner(enabled) {
    if (enabled) {
      statusBanner.className = "status-banner active";
      statusText.textContent = "Real-Time Protection ACTIVE";
    } else {
      statusBanner.className = "status-banner disabled";
      statusText.textContent = "Real-Time Protection PAUSED";
    }
  }

  // Fetch threats specifically on current active tab
  async function loadActiveTabThreats() {
    try {
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      if (!tab || !tab.id) return;

      chrome.runtime.sendMessage({ type: "GET_TAB_THREATS", tabId: tab.id }, (response) => {
        const threats = response?.threats || [];
        currentTabCount.textContent = threats.length;

        if (threats.length === 0) {
          emptyThreats.style.display = "block";
          threatsList.innerHTML = "";
          threatsList.appendChild(emptyThreats);
        } else {
          emptyThreats.style.display = "none";
          threatsList.innerHTML = "";

          threats.slice(-10).reverse().forEach(t => {
            const item = document.createElement("div");
            item.className = "threat-item";
            item.innerHTML = `
              <div class="threat-item-header">
                <span class="threat-target" title="${escapeHtml(t.url)}">${escapeHtml(t.url)}</span>
                <span class="threat-score">${t.score}/100</span>
              </div>
              <div class="threat-reason">${escapeHtml(t.reasons?.[0] || t.category)}</div>
            `;
            threatsList.appendChild(item);
          });
        }
      });
    } catch (e) {
      console.warn("[ShieldLens] Active tab threat load err:", e);
    }
  }

  // Toggle Real-Time Protection Handler
  protectionToggle.addEventListener("change", async (e) => {
    const isChecked = e.target.checked;
    await chrome.storage.local.set({ protectionEnabled: isChecked });
    updateStatusBanner(isChecked);
  });

  // Save VirusTotal API Key from popup
  btnSaveKey.addEventListener("click", async () => {
    const key = (vtApiKeyInput.value || "").trim();
    if (!key) return;

    btnSaveKey.textContent = "Testing...";
    chrome.runtime.sendMessage({ type: "TEST_VIRUSTOTAL_KEY", apiKey: key }, async (res) => {
      if (res && res.valid) {
        await chrome.storage.local.set({ virusTotalApiKey: key });
        btnSaveKey.textContent = "Saved!";
        setTimeout(() => loadDashboardData(), 800);
      } else {
        alert(res?.message || "Invalid VirusTotal API Key. Please check the key.");
        btnSaveKey.textContent = "Activate";
      }
    });
  });

  // Rescan Current Page Action
  btnRescan.addEventListener("click", async () => {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (tab && tab.id) {
      btnRescan.textContent = "Scanning...";
      chrome.scripting.executeScript({
        target: { tabId: tab.id },
        func: () => {
          // Re-trigger mutation observer scan in page
          window.dispatchEvent(new Event("resize"));
        }
      }).finally(() => {
        setTimeout(() => {
          btnRescan.innerHTML = "<span>🔄</span> Rescan Page";
          loadActiveTabThreats();
        }, 600);
      });
    }
  });

  // Open Options Page
  btnOptions.addEventListener("click", () => {
    chrome.runtime.openOptionsPage();
  });

  function formatNumber(num) {
    if (!num) return "0";
    if (num >= 1000) return (num / 1000).toFixed(1) + "k";
    return String(num);
  }

  function escapeHtml(str) {
    if (!str) return "";
    const div = document.createElement("div");
    div.textContent = str;
    return div.innerHTML;
  }

  // Initialize
  await loadDashboardData();
});
