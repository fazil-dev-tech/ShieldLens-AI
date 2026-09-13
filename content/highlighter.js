/**
 * ShieldLens AI - Visual Highlighter & Safe Click Interceptor
 * Injects glowing borders, security badges, glassmorphic tooltips,
 * and intercepts clicks on dangerous links and APK files.
 */

const ShieldLensHighlighter = (() => {
  // Shared active tooltip element
  let activeTooltip = null;
  let activeModal = null;

  // Create or retrieve global tooltip container
  function getOrCreateTooltip() {
    let el = document.getElementById("shieldlens-global-tooltip");
    if (!el) {
      el = document.createElement("div");
      el.id = "shieldlens-global-tooltip";
      el.className = "shieldlens-tooltip-card";
      document.body.appendChild(el);
    }
    return el;
  }

  // Show interactive threat breakdown tooltip
  function showTooltip(targetEl, result) {
    const tooltip = getOrCreateTooltip();
    const rect = targetEl.getBoundingClientRect();

    const isMalicious = result.verdict === "MALICIOUS";
    const isCaution = result.verdict === "CAUTION";
    const scoreColor = isMalicious ? "#EF4444" : (isCaution ? "#F59E0B" : "#10B981");

    let reasonsHtml = result.reasons.map(r => `<li>${escapeHtml(r)}</li>`).join("");
    
    let vtHtml = "";
    if (result.vtResult && result.vtResult.success && result.vtResult.data) {
      const vt = result.vtResult.data;
      vtHtml = `
        <div class="shieldlens-vt-intel">
          <div class="shieldlens-vt-header">
            <span class="shieldlens-vt-badge">VirusTotal Intel</span>
            <span class="shieldlens-vt-stat">${vt.malicious}/${vt.totalVendors} Vendors Flagged</span>
          </div>
          ${vt.flaggedBy && vt.flaggedBy.length > 0 ? `
            <div class="shieldlens-vt-vendors">
              ${vt.flaggedBy.map(f => `<span class="shieldlens-vendor-tag">${f.vendor}: ${f.result}</span>`).join(" ")}
            </div>
          ` : ""}
        </div>
      `;
    }

    tooltip.innerHTML = `
      <div class="shieldlens-tooltip-header">
        <span class="shieldlens-shield-icon">🛡️</span>
        <span class="shieldlens-tooltip-title">ShieldLens Threat Radar</span>
        <span class="shieldlens-score-pill" style="background: ${scoreColor}20; color: ${scoreColor}; border: 1px solid ${scoreColor}50">
          Risk: ${result.riskScore}/100
        </span>
      </div>
      <div class="shieldlens-tooltip-body">
        <div class="shieldlens-verdict-banner ${result.verdict.toLowerCase()}">
          ${isMalicious ? "🚨 CRITICAL SECURITY ALERT" : (isCaution ? "⚠️ CAUTIONARY WARNING" : "✓ VERIFIED SAFE")}
        </div>
        <ul class="shieldlens-reasons-list">
          ${reasonsHtml}
        </ul>
        ${vtHtml}
      </div>
      <div class="shieldlens-tooltip-footer">
        <span class="shieldlens-tip-text">Real-time local analysis</span>
        <button class="shieldlens-dismiss-btn" id="shieldlens-dismiss-trigger">Dismiss Badge</button>
      </div>
    `;

    // Position tooltip above or below target element
    const topPos = rect.top + window.scrollY - 10;
    const leftPos = rect.left + window.scrollX;
    
    tooltip.style.top = `${Math.max(10, topPos - 180)}px`;
    tooltip.style.left = `${Math.max(10, Math.min(window.innerWidth - 340, leftPos))}px`;
    tooltip.classList.add("shieldlens-visible");

    // Dismiss handler
    const dismissBtn = tooltip.querySelector("#shieldlens-dismiss-trigger");
    if (dismissBtn) {
      dismissBtn.onclick = (e) => {
        e.stopPropagation();
        hideTooltip();
        targetEl.classList.remove("shieldlens-highlight-red", "shieldlens-highlight-green", "shieldlens-highlight-amber");
        const badge = targetEl.querySelector(".shieldlens-badge");
        if (badge) badge.remove();
      };
    }
  }

  function hideTooltip() {
    const el = document.getElementById("shieldlens-global-tooltip");
    if (el) el.classList.remove("shieldlens-visible");
  }

  // Active Click Interception Modal (Prevents downloading APK or opening malicious link)
  function showInterceptionModal(targetUrl, result) {
    if (activeModal) activeModal.remove();

    const modal = document.createElement("div");
    modal.className = "shieldlens-interception-overlay";
    modal.innerHTML = `
      <div class="shieldlens-modal-card">
        <div class="shieldlens-modal-header">
          <div class="shieldlens-modal-icon">🛑</div>
          <div class="shieldlens-modal-titles">
            <h2>SECURITY THREAT INTERCEPTED</h2>
            <p>ShieldLens AI blocked navigation to prevent device compromise.</p>
          </div>
        </div>
        <div class="shieldlens-modal-body">
          <div class="shieldlens-danger-box">
            <span class="shieldlens-danger-tag">THREAT SCORE: ${result.riskScore}/100</span>
            <p class="shieldlens-dest-url"><strong>Target:</strong> <code>${escapeHtml(targetUrl)}</code></p>
          </div>
          <div class="shieldlens-threat-reasons">
            <h4>Security Violations Detected:</h4>
            <ul>
              ${result.reasons.map(r => `<li>${escapeHtml(r)}</li>`).join("")}
            </ul>
            ${result.fileInfo && result.fileInfo.isApk ? `
              <div class="shieldlens-apk-warning">
                ⚠️ <strong>WARNING:</strong> Installing APK files sent through messaging apps is the #1 vector for Android Banking Trojans, SMS OTP stealers, and WhatsApp account hijacks.
              </div>
            ` : ""}
          </div>
        </div>
        <div class="shieldlens-modal-actions">
          <button class="shieldlens-btn-safe" id="shieldlens-btn-block">✕ BLOCK & STAY SAFE (Recommended)</button>
          <button class="shieldlens-btn-danger" id="shieldlens-btn-proceed">I understand the risks, proceed anyway</button>
        </div>
      </div>
    `;

    document.body.appendChild(modal);
    activeModal = modal;

    // Block button
    modal.querySelector("#shieldlens-btn-block").onclick = () => {
      modal.remove();
      activeModal = null;
    };

    // Proceed button
    modal.querySelector("#shieldlens-btn-danger").onclick = () => {
      modal.remove();
      activeModal = null;
      window.open(targetUrl, "_blank", "noopener,noreferrer");
    };
  }

  // Apply visual highlight and badge to an element
  function applyHighlight(element, result, config = {}) {
    if (!element || element.dataset.shieldlensAnalyzed === "true") return;
    element.dataset.shieldlensAnalyzed = "true";

    const { verdict, riskScore, fileInfo } = result;

    if (verdict === "MALICIOUS") {
      element.classList.add("shieldlens-highlight-red");
      
      // Create Red Alert Badge
      const badge = document.createElement("span");
      badge.className = "shieldlens-badge red";
      const isApk = fileInfo && fileInfo.isApk;
      badge.innerHTML = isApk ? "🚨 UNTRUSTED APK" : "🚨 THREAT";
      badge.title = "Click to inspect threat details";

      // Attach tooltip triggers
      badge.addEventListener("mouseenter", () => showTooltip(element, result));
      element.addEventListener("mouseleave", hideTooltip);
      badge.addEventListener("click", (e) => {
        e.stopPropagation();
        showTooltip(element, result);
      });

      // Insert badge
      if (element.firstChild) {
        element.insertBefore(badge, element.firstChild);
      } else {
        element.appendChild(badge);
      }

      // Safe Click Interceptor for dangerous links or APK download buttons
      if (config.interceptClicks !== false) {
        const interceptTarget = element.tagName === "A" ? element : element.querySelector("a, button, [role='button']");
        const clickElem = interceptTarget || element;

        clickElem.addEventListener("click", (e) => {
          const href = element.tagName === "A" ? element.href : (element.querySelector("a")?.href || "#");
          if (href && href !== "#" && !href.startsWith("javascript:")) {
            e.preventDefault();
            e.stopPropagation();
            showInterceptionModal(href, result);
          } else if (isApk) {
            e.preventDefault();
            e.stopPropagation();
            showInterceptionModal(fileInfo.label, result);
          }
        }, true);
      }
    } else if (verdict === "CAUTION") {
      element.classList.add("shieldlens-highlight-amber");
      
      const badge = document.createElement("span");
      badge.className = "shieldlens-badge amber";
      badge.innerHTML = "⚠️ CAUTION";
      badge.addEventListener("mouseenter", () => showTooltip(element, result));
      element.addEventListener("mouseleave", hideTooltip);

      if (element.firstChild) {
        element.insertBefore(badge, element.firstChild);
      } else {
        element.appendChild(badge);
      }
    } else if (verdict === "SAFE" && config.highlightSafeLinks) {
      // Subtle green highlight for verified links
      if (element.tagName === "A" || element.querySelector("a")) {
        element.classList.add("shieldlens-highlight-green");
        const badge = document.createElement("span");
        badge.className = "shieldlens-badge green";
        badge.innerHTML = "✓ SAFE";
        badge.addEventListener("mouseenter", () => showTooltip(element, result));
        element.addEventListener("mouseleave", hideTooltip);

        if (element.firstChild) {
          element.insertBefore(badge, element.firstChild);
        } else {
          element.appendChild(badge);
        }
      }
    }
  }

  function escapeHtml(str) {
    if (!str) return "";
    const div = document.createElement("div");
    div.textContent = str;
    return div.innerHTML;
  }

  return {
    applyHighlight,
    showTooltip,
    hideTooltip,
    showInterceptionModal
  };
})();
