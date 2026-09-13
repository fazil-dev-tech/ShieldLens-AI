/**
 * ShieldLens AI - Options Page Controller
 * Manages VirusTotal credentials, detection sensitivity, and custom domain rules.
 */

document.addEventListener("DOMContentLoaded", async () => {
  const vtKeyInput = document.getElementById("vt-key");
  const btnTestKey = document.getElementById("btn-test-key");
  const keyStatusMsg = document.getElementById("key-status-msg");
  const optQuotaText = document.getElementById("opt-quota-text");
  const optQuotaBar = document.getElementById("opt-quota-bar");

  const toggleHighlightSafe = document.getElementById("toggle-highlight-safe");
  const toggleInterceptClicks = document.getElementById("toggle-intercept-clicks");

  const whitelistInput = document.getElementById("whitelist-input");
  const btnAddWhitelist = document.getElementById("btn-add-whitelist");
  const whitelistTags = document.getElementById("whitelist-tags");

  const blacklistInput = document.getElementById("blacklist-input");
  const btnAddBlacklist = document.getElementById("btn-add-blacklist");
  const blacklistTags = document.getElementById("blacklist-tags");

  const btnSaveAll = document.getElementById("btn-save-all");
  const saveStatusMsg = document.getElementById("save-status-msg");

  let localWhitelist = [];
  let localBlacklist = [];

  // Load Saved Configuration
  async function loadSettings() {
    const config = await chrome.storage.local.get([
      "virusTotalApiKey",
      "virusTotalQuota",
      "sensitivity",
      "highlightSafeLinks",
      "interceptClicks",
      "whitelist",
      "blacklist"
    ]);

    // API Key
    vtKeyInput.value = config.virusTotalApiKey || "";

    // Quota
    const quota = config.virusTotalQuota || { usedToday: 0, maxPerDay: 500 };
    optQuotaText.textContent = `${quota.usedToday} / ${quota.maxPerDay} Used Today`;
    const pct = Math.min(100, Math.round((quota.usedToday / quota.maxPerDay) * 100));
    optQuotaBar.style.width = `${pct}%`;

    // Sensitivity Radio
    const sens = config.sensitivity || "balanced";
    const radio = document.querySelector(`input[name="sensitivity"][value="${sens}"]`);
    if (radio) radio.checked = true;

    // Toggles
    toggleHighlightSafe.checked = config.highlightSafeLinks !== false;
    toggleInterceptClicks.checked = config.interceptClicks !== false;

    // Domains
    localWhitelist = [...(config.whitelist || [])];
    localBlacklist = [...(config.blacklist || [])];
    renderTags();
  }

  // Render Whitelist & Blacklist Tag Badges
  function renderTags() {
    whitelistTags.innerHTML = "";
    localWhitelist.forEach((domain, idx) => {
      const li = document.createElement("li");
      li.className = "tag-item";
      li.innerHTML = `<span>${escapeHtml(domain)}</span> <span class="tag-remove" data-type="white" data-idx="${idx}">&times;</span>`;
      whitelistTags.appendChild(li);
    });

    blacklistTags.innerHTML = "";
    localBlacklist.forEach((domain, idx) => {
      const li = document.createElement("li");
      li.className = "tag-item";
      li.innerHTML = `<span>${escapeHtml(domain)}</span> <span class="tag-remove" data-type="black" data-idx="${idx}">&times;</span>`;
      blacklistTags.appendChild(li);
    });

    // Attach remove handlers
    document.querySelectorAll(".tag-remove").forEach(btn => {
      btn.onclick = (e) => {
        const type = e.target.dataset.type;
        const idx = parseInt(e.target.dataset.idx, 10);
        if (type === "white") localWhitelist.splice(idx, 1);
        else localBlacklist.splice(idx, 1);
        renderTags();
      };
    });
  }

  // Add Whitelist Domain
  btnAddWhitelist.onclick = () => {
    const val = whitelistInput.value.trim().toLowerCase();
    if (val && !localWhitelist.includes(val)) {
      localWhitelist.push(val);
      whitelistInput.value = "";
      renderTags();
    }
  };

  // Add Blacklist Domain
  btnAddBlacklist.onclick = () => {
    const val = blacklistInput.value.trim().toLowerCase();
    if (val && !localBlacklist.includes(val)) {
      localBlacklist.push(val);
      blacklistInput.value = "";
      renderTags();
    }
  };

  // Test VirusTotal API Key
  btnTestKey.onclick = () => {
    const key = vtKeyInput.value.trim();
    if (!key) {
      keyStatusMsg.innerHTML = "<font color='#EF4444'>Please enter an API key first.</font>";
      return;
    }

    btnTestKey.textContent = "Connecting...";
    chrome.runtime.sendMessage({ type: "TEST_VIRUSTOTAL_KEY", apiKey: key }, (res) => {
      btnTestKey.textContent = "Test Key";
      if (res && res.valid) {
        keyStatusMsg.innerHTML = `<font color='#10B981'>✓ Valid key! Connected as: <strong>${escapeHtml(res.username)}</strong></font>`;
      } else {
        keyStatusMsg.innerHTML = `<font color='#EF4444'>✕ Connection failed: ${escapeHtml(res?.message || "Invalid Key")}</font>`;
      }
    });
  };

  // Save All Changes
  btnSaveAll.onclick = async () => {
    const selectedSens = document.querySelector('input[name="sensitivity"]:checked')?.value || "balanced";

    await chrome.storage.local.set({
      virusTotalApiKey: vtKeyInput.value.trim(),
      sensitivity: selectedSens,
      highlightSafeLinks: toggleHighlightSafe.checked,
      interceptClicks: toggleInterceptClicks.checked,
      whitelist: localWhitelist,
      blacklist: localBlacklist
    });

    saveStatusMsg.textContent = "✓ Settings successfully saved!";
    setTimeout(() => {
      saveStatusMsg.textContent = "";
    }, 2500);
  };

  function escapeHtml(str) {
    if (!str) return "";
    const div = document.createElement("div");
    div.textContent = str;
    return div.innerHTML;
  }

  await loadSettings();
});
