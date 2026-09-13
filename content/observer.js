/**
 * ShieldLens AI - Real-Time DOM Observer
 * Adaptive continuous monitoring for WhatsApp Web, Telegram Web,
 * Instagram Direct, Webmail (Gmail/Outlook), and generic web pages.
 */

(() => {
  let isScanning = false;
  let scanDebounceTimer = null;
  const processedElements = new WeakSet();

  // User configuration cache
  let currentConfig = {
    protectionEnabled: true,
    sensitivity: "balanced",
    highlightSafeLinks: true,
    interceptClicks: true,
    whitelist: [],
    blacklist: []
  };

  // Load configuration from background storage
  async function loadConfig() {
    try {
      const stored = await chrome.storage.local.get([
        "protectionEnabled",
        "sensitivity",
        "highlightSafeLinks",
        "interceptClicks",
        "whitelist",
        "blacklist"
      ]);
      currentConfig = { ...currentConfig, ...stored };
    } catch (e) {
      console.warn("[ShieldLens] Storage load fallback:", e);
    }
  }

  // Identify Host Platform
  function detectPlatform() {
    const host = window.location.hostname;
    if (host.includes("whatsapp.com")) return "WHATSAPP";
    if (host.includes("telegram.org")) return "TELEGRAM";
    if (host.includes("instagram.com")) return "INSTAGRAM";
    if (host.includes("mail.google.com")) return "GMAIL";
    if (host.includes("outlook.live.com") || host.includes("outlook.office.com")) return "OUTLOOK";
    return "WEB_GENERIC";
  }

  // Target DOM selectors per platform
  function getCandidateElements() {
    const platform = detectPlatform();
    let selectors = [];

    switch (platform) {
      case "WHATSAPP":
        selectors = [
          "div[data-pre-plain-text]",
          ".copyable-text",
          "span.selectable-text",
          "div[title*='.apk']",
          "span[title*='.apk']",
          "div[role='row'] .message-in",
          "div[role='row'] .message-out",
          "a[href]"
        ];
        break;

      case "TELEGRAM":
        selectors = [
          ".message-content",
          ".bubble-content",
          ".text-content",
          ".document-message",
          "a.anchor-url",
          "a[href]"
        ];
        break;

      case "INSTAGRAM":
        selectors = [
          "div[role='row'] div[dir='auto']",
          "div[role='row']",
          "a[href]"
        ];
        break;

      case "GMAIL":
        selectors = [
          ".a3s.aiL", // Email body container
          ".adn.ads",
          "a[href]",
          ".aZo" // Attachment chips
        ];
        break;

      case "OUTLOOK":
        selectors = [
          ".wide-content-host",
          ".email-content",
          "a[href]",
          "div[aria-label='Email content']"
        ];
        break;

      default:
        // Generic Web URL
        selectors = [
          "a[href]",
          "p",
          "div.comment",
          "div.message",
          "li.post"
        ];
        break;
    }

    try {
      return Array.from(document.querySelectorAll(selectors.join(", ")));
    } catch (e) {
      return Array.from(document.querySelectorAll("a[href], p"));
    }
  }

  // Extract inspection parameters from element
  function extractTargetInfo(el) {
    const text = el.innerText || el.textContent || "";
    let url = "";
    let filename = "";

    // Direct link
    if (el.tagName === "A" && el.href) {
      url = el.href;
    } else {
      // Find embedded links
      const childLink = el.querySelector("a[href]");
      if (childLink) url = childLink.href;
    }

    // Check for inline URLs in text
    if (!url) {
      const urlMatch = text.match(/https?:\/\/[^\s<>"{}|\\^`]+/i);
      if (urlMatch) url = urlMatch[0];
    }

    // Check for file attachment indicators (e.g. WhatsApp document names)
    const titleAttr = el.getAttribute("title") || "";
    const ariaAttr = el.getAttribute("aria-label") || "";
    if (/\.(apk|exe|scr|bat|msi|vbs|zip)/i.test(titleAttr)) filename = titleAttr;
    else if (/\.(apk|exe|scr|bat|msi|vbs|zip)/i.test(ariaAttr)) filename = ariaAttr;
    else if (/\.(apk|exe|scr|bat|msi|vbs|zip)/i.test(text)) {
      const fileMatch = text.match(/[\w-]+\.(apk|exe|scr|bat|msi|vbs|zip)/i);
      if (fileMatch) filename = fileMatch[0];
    }

    return { text: text.trim(), url: url.trim(), filename: filename.trim() };
  }

  // Process a batch of unanalyzed elements
  async function processCandidateBatch() {
    if (!currentConfig.protectionEnabled) return;
    if (isScanning) return;
    isScanning = true;

    try {
      const candidates = getCandidateElements();
      const unanalyzed = candidates.filter(el => !processedElements.has(el) && el.dataset.shieldlensAnalyzed !== "true");

      if (unanalyzed.length === 0) {
        isScanning = false;
        return;
      }

      let scannedCount = 0;
      let threatsCount = 0;
      let safeCount = 0;
      const newThreats = [];

      for (const el of unanalyzed.slice(0, 40)) { // Batch limit 40 elements per tick
        processedElements.add(el);

        const { text, url, filename } = extractTargetInfo(el);
        if (!text && !url && !filename) continue;

        scannedCount++;

        // 1. Run Instant Local Threat Analyzer
        const analysis = await ShieldLensAnalyzer.analyzeTarget({
          text,
          url,
          filename,
          whitelist: currentConfig.whitelist || [],
          blacklist: currentConfig.blacklist || []
        });

        // 2. Query VirusTotal if suspicious or unknown URL
        if (url && (analysis.verdict === "MALICIOUS" || analysis.verdict === "CAUTION")) {
          try {
            const vtResp = await chrome.runtime.sendMessage({
              type: "CHECK_VIRUSTOTAL",
              url
            });
            if (vtResp && vtResp.success && vtResp.data) {
              analysis.vtResult = vtResp;
              if (vtResp.data.malicious > 0) {
                analysis.riskScore = Math.max(analysis.riskScore, 95);
                analysis.verdict = "MALICIOUS";
                analysis.reasons.unshift(`VirusTotal Detection: ${vtResp.data.malicious}/${vtResp.data.totalVendors} security vendors flagged as Malicious`);
              }
            }
          } catch (vtErr) {
            // Background query non-blocking fallback
          }
        }

        // 3. Apply Visual Highlights
        ShieldLensHighlighter.applyHighlight(el, analysis, currentConfig);

        // Update local cycle counters
        if (analysis.verdict === "MALICIOUS") {
          threatsCount++;
          newThreats.push({
            url: url || filename || text.slice(0, 30),
            category: analysis.threatCategory,
            score: analysis.riskScore,
            reasons: analysis.reasons,
            time: new Date().toLocaleTimeString()
          });
        } else if (analysis.verdict === "SAFE") {
          safeCount++;
        }
      }

      // 4. Report batch scan metrics to Background Worker
      if (scannedCount > 0) {
        chrome.runtime.sendMessage({
          type: "REPORT_BATCH_SCAN",
          scannedCount,
          threatsCount,
          safeCount,
          newThreats
        }).catch(() => {});
      }
    } catch (err) {
      console.error("[ShieldLens] Observer batch scan error:", err);
    } finally {
      isScanning = false;
    }
  }

  // Debounced scan trigger
  function scheduleScan() {
    clearTimeout(scanDebounceTimer);
    scanDebounceTimer = setTimeout(processCandidateBatch, 80);
  }

  // Initialize Continuous MutationObserver
  async function initializeObserver() {
    await loadConfig();

    // Listen for configuration updates from popup/options
    chrome.storage.onChanged.addListener((changes) => {
      for (const [key, change] of Object.entries(changes)) {
        if (key in currentConfig) {
          currentConfig[key] = change.newValue;
        }
      }
      // Re-trigger scan if protection re-enabled
      if (changes.protectionEnabled?.newValue) {
        scheduleScan();
      }
    });

    // Initial scan
    scheduleScan();

    // Observe live DOM changes (new chat messages, scrolls, incoming files)
    const observer = new MutationObserver((mutations) => {
      let shouldScan = false;
      for (const m of mutations) {
        if (m.addedNodes.length > 0) {
          shouldScan = true;
          break;
        }
      }
      if (shouldScan) scheduleScan();
    });

    observer.observe(document.body, {
      childList: true,
      subtree: true
    });

    console.log(`[ShieldLens] Active monitor initialized on platform: ${detectPlatform()}`);
  }

  // Start after DOM is ready
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initializeObserver);
  } else {
    initializeObserver();
  }
})();
