/**
 * ShieldLens AI - Background Service Worker (Manifest V3)
 * Orchestrates threat intelligence, VirusTotal v3 API calls,
 * caching mechanisms, quota management, and badge telemetry.
 */

// Default Configuration
const DEFAULT_CONFIG = {
  protectionEnabled: true,
  sensitivity: "balanced", // "high" | "balanced" | "relaxed"
  virusTotalApiKey: "fd0f0161bb2de9c58c381b0bc0cebc7247070316e4fe02a4620fa30ba75d0836",
  virusTotalQuota: {
    usedToday: 0,
    maxPerDay: 500,
    lastReset: new Date().toISOString().split("T")[0]
  },
  highlightSafeLinks: true,
  interceptClicks: true,
  whitelist: [
    "google.com", "youtube.com", "github.com", "wikipedia.org",
    "microsoft.com", "apple.com", "amazon.com", "whatsapp.com",
    "telegram.org", "instagram.com", "facebook.com", "linkedin.com",
    "twitter.com", "x.com", "reddit.com", "netflix.com"
  ],
  blacklist: [],
  stats: {
    scannedMessages: 0,
    threatsBlocked: 0,
    safeVerified: 0
  }
};

// In-Memory active tab threat tracking
const tabThreats = new Map();

// Initialize Storage on Install / Startup
chrome.runtime.onInstalled.addListener(async () => {
  const current = await chrome.storage.local.get(null);
  const initial = { ...DEFAULT_CONFIG, ...current };
  
  // Ensure quota object is initialized
  if (!initial.virusTotalQuota) {
    initial.virusTotalQuota = DEFAULT_CONFIG.virusTotalQuota;
  }
  
  await chrome.storage.local.set(initial);
  console.log("[ShieldLens] Initialized background service worker with Manifest V3.");
});

// Daily Quota Reset Helper
async function checkAndResetQuota(config) {
  const today = new Date().toISOString().split("T")[0];
  if (!config.virusTotalQuota || config.virusTotalQuota.lastReset !== today) {
    config.virusTotalQuota = {
      usedToday: 0,
      maxPerDay: 500,
      lastReset: today
    };
    await chrome.storage.local.set({ virusTotalQuota: config.virusTotalQuota });
  }
  return config.virusTotalQuota;
}

// Convert URL to VirusTotal URL identifier (base64url without padding)
function getVirusTotalUrlId(url) {
  try {
    const raw = btoa(unescape(encodeURIComponent(url)));
    return raw.replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
  } catch (e) {
    return btoa(url).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
  }
}

// VirusTotal API v3 Client
async function queryVirusTotal(url) {
  const config = await chrome.storage.local.get([
    "virusTotalApiKey",
    "virusTotalQuota",
    "threatCache"
  ]);
  
  const apiKey = (config.virusTotalApiKey || "").trim();
  if (!apiKey) {
    return { success: false, reason: "NO_API_KEY" };
  }

  const quota = await checkAndResetQuota(config);
  if (quota.usedToday >= quota.maxPerDay) {
    return { success: false, reason: "QUOTA_EXCEEDED", usedToday: quota.usedToday };
  }

  // Check Local Cache first (24-hour expiration)
  const cacheKey = `vt_${url}`;
  const cache = config.threatCache || {};
  const cached = cache[cacheKey];
  const now = Date.now();
  if (cached && now - cached.timestamp < 24 * 60 * 60 * 1000) {
    return { success: true, fromCache: true, data: cached.data };
  }

  const urlId = getVirusTotalUrlId(url);

  try {
    // 1. Fetch analysis for existing URL
    const response = await fetch(`https://www.virustotal.com/api/v3/urls/${urlId}`, {
      method: "GET",
      headers: {
        "x-apikey": apiKey,
        "Accept": "application/json"
      }
    });

    if (response.status === 200) {
      const json = await response.json();
      const stats = json.data?.attributes?.last_analysis_stats || {};
      const results = json.data?.attributes?.last_analysis_results || {};

      // Increment quota
      quota.usedToday += 1;
      await chrome.storage.local.set({ virusTotalQuota: quota });

      const vtData = {
        malicious: stats.malicious || 0,
        suspicious: stats.suspicious || 0,
        harmless: stats.harmless || 0,
        undetected: stats.undetected || 0,
        totalVendors: Object.keys(results).length,
        reputation: json.data?.attributes?.reputation || 0,
        flaggedBy: Object.entries(results)
          .filter(([_, res]) => res.category === "malicious" || res.category === "suspicious")
          .slice(0, 5)
          .map(([vendor, res]) => ({ vendor, result: res.result || res.category }))
      };

      // Save to cache
      cache[cacheKey] = { data: vtData, timestamp: now };
      await chrome.storage.local.set({ threatCache: cache });

      return { success: true, fromCache: false, data: vtData };
    } else if (response.status === 404) {
      // URL not analyzed yet on VT: submit for quick scanning
      const submitResp = await fetch("https://www.virustotal.com/api/v3/urls", {
        method: "POST",
        headers: {
          "x-apikey": apiKey,
          "Content-Type": "application/x-www-form-urlencoded"
        },
        body: `url=${encodeURIComponent(url)}`
      });

      if (submitResp.ok) {
        quota.usedToday += 1;
        await chrome.storage.local.set({ virusTotalQuota: quota });
        return { success: true, pending: true, message: "URL submitted to VirusTotal for analysis." };
      }
    } else if (response.status === 401 || response.status === 403) {
      return { success: false, reason: "INVALID_API_KEY" };
    }

    return { success: false, reason: `HTTP_${response.status}` };
  } catch (err) {
    console.error("[ShieldLens] VirusTotal query failed:", err);
    return { success: false, reason: "NETWORK_ERROR", error: err.message };
  }
}

// Update Extension Icon Badge on Active Tab
function updateTabBadge(tabId) {
  if (!tabId || tabId < 0) return;
  const threats = tabThreats.get(tabId) || [];
  const count = threats.length;

  if (count > 0) {
    chrome.action.setBadgeText({ tabId, text: String(count) });
    chrome.action.setBadgeBackgroundColor({ tabId, color: "#DC2626" });
  } else {
    chrome.action.setBadgeText({ tabId, text: "" });
  }
}

// Clean up tab tracking when closed
chrome.tabs.onRemoved.addListener((tabId) => {
  tabThreats.delete(tabId);
});

// Central Message Dispatcher
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  const tabId = sender.tab?.id;

  switch (message.type) {
    case "CHECK_VIRUSTOTAL":
      queryVirusTotal(message.url).then(sendResponse);
      return true; // Keep response channel open for async

    case "REPORT_BATCH_SCAN":
      // Content script reports metrics from a scan cycle
      (async () => {
        const stored = await chrome.storage.local.get(["stats"]);
        const stats = stored.stats || DEFAULT_CONFIG.stats;

        stats.scannedMessages += message.scannedCount || 0;
        stats.threatsBlocked += message.threatsCount || 0;
        stats.safeVerified += message.safeCount || 0;

        await chrome.storage.local.set({ stats });

        // Update active tab threat log
        if (tabId && message.newThreats && message.newThreats.length > 0) {
          const existing = tabThreats.get(tabId) || [];
          tabThreats.set(tabId, [...existing, ...message.newThreats].slice(-50));
          updateTabBadge(tabId);
        }

        sendResponse({ success: true, stats });
      })();
      return true;

    case "GET_TAB_THREATS":
      const reqTabId = message.tabId || tabId;
      sendResponse({ threats: tabThreats.get(reqTabId) || [] });
      return false;

    case "TEST_VIRUSTOTAL_KEY":
      (async () => {
        const testKey = (message.apiKey || "").trim();
        if (!testKey) {
          sendResponse({ valid: false, message: "API Key cannot be empty." });
          return;
        }

        try {
          const resp = await fetch("https://www.virustotal.com/api/v3/users/current", {
            headers: { "x-apikey": testKey }
          });
          if (resp.ok) {
            const data = await resp.json();
            sendResponse({
              valid: true,
              username: data.data?.id || "Verified User",
              reputation: data.data?.attributes?.reputation
            });
          } else {
            sendResponse({ valid: false, message: `Server responded with HTTP ${resp.status}` });
          }
        } catch (e) {
          sendResponse({ valid: false, message: e.message || "Connection failed." });
        }
      })();
      return true;

    case "CLEAR_TAB_THREATS":
      if (tabId) {
        tabThreats.delete(tabId);
        updateTabBadge(tabId);
      }
      sendResponse({ success: true });
      return false;

    default:
      sendResponse({ error: "Unknown message type" });
      return false;
  }
});
