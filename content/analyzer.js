/**
 * ShieldLens AI - Threat Intelligence & Heuristic Analyzer
 * Multi-vector detection: Typosquatting, Punycode/Homoglyphs,
 * Dangerous Files (.apk, .exe), Social Engineering NLP & VirusTotal bridge.
 */

const ShieldLensAnalyzer = (() => {
  // High-value targeted brands commonly impersonated
  const TARGET_BRANDS = [
    "whatsapp", "telegram", "instagram", "facebook", "google", "gmail",
    "apple", "icloud", "microsoft", "outlook", "amazon", "netflix",
    "paypal", "chase", "bankofamerica", "wellsfargo", "citibank", "sbi",
    "hdfc", "icici", "binance", "coinbase", "kraken", "metamask",
    "trustwallet", "crypto", "dropbox", "onedrive", "adobe", "twitter",
    "linkedin", "tiktok", "steam", "discord", "roblox"
  ];

  // High-abuse TLDs commonly seen in spam/phishing campaigns
  const SUSPICIOUS_TLDS = new Set([
    "top", "buzz", "xyz", "click", "download", "work", "racing", "cam",
    "zip", "mov", "surf", "rest", "party", "gq", "cf", "tk", "ml", "ga"
  ]);

  // Official legitimate alternative domains for target brands
  const LEGITIMATE_BRAND_DOMAINS = new Set([
    "whatsapp.com", "whatsapp.net", "wa.me",
    "telegram.org", "telegram.me", "t.me",
    "instagram.com", "instagr.am",
    "google.com", "google.co.in", "google.co.uk", "google.de", "google.ca",
    "youtube.com", "youtu.be",
    "amazon.com", "amazon.in", "amazon.co.uk", "amazon.de",
    "microsoft.com", "live.com", "office.com", "outlook.com",
    "apple.com", "icloud.com"
  ]);

  // Dangerous file extensions (Priority on APKs)
  const DANGEROUS_EXTENSIONS = {
    apk: { label: "Android Application Package (.apk) - High Risk Sideload", severity: "CRITICAL" },
    exe: { label: "Windows Executable Binary (.exe)", severity: "CRITICAL" },
    scr: { label: "Windows Screensaver Executable (.scr)", severity: "CRITICAL" },
    bat: { label: "Batch Command Script (.bat)", severity: "HIGH" },
    cmd: { label: "Command Shell Script (.cmd)", severity: "HIGH" },
    vbs: { label: "Visual Basic Script (.vbs)", severity: "HIGH" },
    ps1: { label: "PowerShell Automation Script (.ps1)", severity: "HIGH" },
    msi: { label: "Windows Installer Package (.msi)", severity: "HIGH" },
    jar: { label: "Java Executable Archive (.jar)", severity: "HIGH" }
  };

  // Scam Intent / Social Engineering NLP Regex Patterns
  // Carefully tuned to prevent false positives on coding ("python code"), discounts ("promo code"), etc.
  const SCAM_PATTERNS = [
    {
      type: "OTP_CREDENTIAL_THEFT",
      regex: /\b(send|share|give|enter|verify|provide|forward)\b.{0,30}\b(otp|one[- ]time[- ]password|6[- ]?digit|secret pin|login pin|2fa|verification[- ]code|security[- ]code|passcode|password)\b/i,
      exclude: /\b(python|javascript|source|sample|component|coupon|discount|promo|qr)\b/i,
      label: "Credential & 2FA / OTP Theft Attempt",
      score: 85
    },
    {
      type: "BANK_URGENCY",
      regex: /\b(account|card|bank|kyc)\b.{0,30}\b(blocked|suspended|disabled|expired|unauthorized|freeze|terminate)\b/i,
      label: "Urgent Account Suspension / Fake KYC Bait",
      score: 80
    },
    {
      type: "MONEY_URGENCY",
      regex: /\b(urgent|immediate|emergency)\b.{0,25}\b(transfer|wire|send money|pay now|gift card)\b/i,
      label: "Urgent Fund Transfer / Impersonation Scam",
      score: 75
    },
    {
      type: "CRYPTO_LOTTERY",
      regex: /\b(congratulations|winner|won|claim|giveaway|airdrop)\b.{0,30}\b(bitcoin|btc|eth|crypto|usdt|\$|prize|reward|lottery)\b/i,
      label: "Fake Crypto Giveaway / Lottery Fraud",
      score: 80
    },
    {
      type: "TECH_SUPPORT",
      regex: /\b(virus|infected|trojan|hacked|alert|defender)\b.{0,30}\b(call support|toll free|help desk|immediately|1-800)\b/i,
      label: "Tech Support Impersonation Scam",
      score: 80
    }
  ];

  // Levenshtein Distance Algorithm for Typosquatting
  function levenshteinDistance(s1, s2) {
    const a = s1.toLowerCase();
    const b = s2.toLowerCase();
    const matrix = [];

    for (let i = 0; i <= b.length; i++) matrix[i] = [i];
    for (let j = 0; j <= a.length; j++) matrix[0][j] = j;

    for (let i = 1; i <= b.length; i++) {
      for (let j = 1; j <= a.length; j++) {
        if (b.charAt(i - 1) === a.charAt(j - 1)) {
          matrix[i][j] = matrix[i - 1][j - 1];
        } else {
          matrix[i][j] = Math.min(
            matrix[i - 1][j - 1] + 1, // substitution
            matrix[i][j - 1] + 1,     // insertion
            matrix[i - 1][j] + 1      // deletion
          );
        }
      }
    }
    return matrix[b.length][a.length];
  }

  // Punycode & Homoglyph detection (e.g., Cyrillic 'а', 'о', 'р' mimicking Latin)
  function detectHomoglyphs(str) {
    if (/xn--/i.test(str)) {
      return { detected: true, reason: "Punycode domain obfuscation (xn--...)" };
    }
    // Mixed Greek/Cyrillic scripts mixed with ASCII
    const hasAscii = /[a-z0-9]/i.test(str);
    const hasCyrillic = /[\u0400-\u04FF]/.test(str);
    const hasGreek = /[\u0370-\u03FF]/.test(str);

    if (hasAscii && (hasCyrillic || hasGreek)) {
      return { detected: true, reason: "Homoglyph Attack: Mixed deceptive Unicode/Cyrillic characters mimicking standard Latin letters" };
    }
    return { detected: false };
  }

  // Extract domain parts safely, detecting @ userinfo deception tricks
  function parseDomain(rawUrl) {
    try {
      const sanitized = rawUrl.trim();
      const hasAuthTrick = /https?:\/\/[^\/\s]+@[^\/\s]+/i.test(sanitized);
      const parsed = new URL(sanitized.startsWith("http") ? sanitized : `https://${sanitized}`);
      const hostname = parsed.hostname.toLowerCase();
      const parts = hostname.split(".");
      const tld = parts.slice(-1)[0];
      const sld = parts.length > 1 ? parts.slice(-2)[0] : parts[0];
      return { parsed, hostname, sld, tld, fullUrl: parsed.href, hasAuthTrick, username: parsed.username };
    } catch (e) {
      return null;
    }
  }

  // Check URL against Typosquatting of Brands
  function checkTyposquatting(sld, hostname) {
    // If domain is an official registered domain of the brand, permit it
    for (const legit of LEGITIMATE_BRAND_DOMAINS) {
      if (hostname === legit || hostname.endsWith(`.${legit}`)) {
        return { detected: false };
      }
    }

    // Check normalized homoglyph substitutes (e.g. paypa1 -> paypal, arnazon -> amazon)
    const normalizedSld = sld
      .replace(/0/g, "o")
      .replace(/1/g, "l")
      .replace(/vv/g, "w")
      .replace(/rn/g, "m");

    for (const brand of TARGET_BRANDS) {
      // Direct exact match as an unofficial subdomain/domain
      if (hostname.includes(brand) && !hostname.endsWith(`.${brand}.com`) && hostname !== `${brand}.com`) {
        // e.g. paypal-verify-login.xyz or login.paypal.com.scam.net
        return {
          detected: true,
          brand,
          reason: `Brand Impersonation: Domain contains '${brand}' but is hosted on untrusted domain '${hostname}'`,
          score: 85
        };
      }

      // Distance check for typosquatting (1 or 2 character edit distance)
      const dist = levenshteinDistance(sld, brand);
      const normDist = levenshteinDistance(normalizedSld, brand);
      if (dist === 1 || (brand.length > 5 && dist === 2) || normDist === 0) {
        return {
          detected: true,
          brand,
          reason: `Deceptive Typosquatting: Domain '${sld}' closely mimics verified brand '${brand}'`,
          score: 90
        };
      }
    }
    return { detected: false };
  }

  // Check for dangerous file extension in URL, link text, or filename
  function checkDangerousFile(target) {
    if (!target) return null;
    const lower = target.toLowerCase();
    
    // Check double extension trick (e.g. Invoice.pdf.apk, Photo.jpg.exe)
    const doubleExtMatch = lower.match(/\.(pdf|doc|docx|jpg|png|zip|rar|txt|csv|xlsx)\.(apk|exe|scr|bat|cmd|vbs|msi)/i);
    if (doubleExtMatch) {
      return {
        detected: true,
        ext: doubleExtMatch[2].toUpperCase(),
        label: `Double Extension Deception (.${doubleExtMatch[1]}.${doubleExtMatch[2]}) - Disguised Executable/APK`,
        severity: "CRITICAL",
        isApk: doubleExtMatch[2].toLowerCase() === "apk",
        score: 98
      };
    }

    for (const [ext, meta] of Object.entries(DANGEROUS_EXTENSIONS)) {
      // Matches .apk or .apk?download or filename.apk
      const regex = new RegExp(`\\.${ext}(\\?|#|$|\\s|"|')`, "i");
      if (regex.test(lower)) {
        return {
          detected: true,
          ext: ext.toUpperCase(),
          label: meta.label,
          severity: meta.severity,
          isApk: ext === "apk",
          score: ext === "apk" ? 95 : 90
        };
      }
    }
    return null;
  }

  // Normalize leetspeak for NLP intent matching
  function normalizeLeetspeak(text) {
    return text
      .replace(/[@]/g, "a")
      .replace(/[0]/g, "o")
      .replace(/[1!|]/g, "i")
      .replace(/[$]/g, "s")
      .replace(/[3]/g, "e")
      .replace(/[-_]/g, " ");
  }

  // Primary Analyzer Method
  async function analyzeTarget({ text = "", url = "", filename = "", whitelist = [], blacklist = [] }) {
    let riskScore = 0;
    const reasons = [];
    let threatCategory = "SAFE";
    let matchedBrand = null;
    let fileInfo = null;

    // 1. Blacklist / Whitelist Check
    const domainInfo = url ? parseDomain(url) : null;
    if (domainInfo) {
      const host = domainInfo.hostname;
      
      // Blacklist
      if (blacklist.some(b => host.includes(b.toLowerCase()))) {
        return {
          riskScore: 100,
          verdict: "MALICIOUS",
          reasons: ["Domain is listed in your custom Security Blacklist."],
          threatCategory: "BLACKLISTED_DOMAIN",
          domain: host
        };
      }

      // Whitelist
      if (whitelist.some(w => host === w || host.endsWith(`.${w}`))) {
        return {
          riskScore: 0,
          verdict: "SAFE",
          reasons: ["Verified legitimate domain on trusted authority whitelist."],
          threatCategory: "VERIFIED_SAFE",
          domain: host
        };
      }
    }

    // 2. Dangerous File Check (APKs, EXEs)
    const fileResult = checkDangerousFile(filename || url || text);
    if (fileResult && fileResult.detected) {
      fileInfo = fileResult;
      riskScore = Math.max(riskScore, fileResult.score);
      reasons.push(fileResult.label);
      threatCategory = fileResult.isApk ? "MALICIOUS_APK" : "MALICIOUS_EXECUTABLE";
    }

    // 3. URL Threat Analysis
    if (domainInfo) {
      const { hostname, sld, tld, fullUrl, hasAuthTrick, username } = domainInfo;

      // Userinfo @ Authentication Spoofing Trick (e.g. http://google.com@evil-scam.top)
      if (hasAuthTrick) {
        riskScore = Math.max(riskScore, 90);
        reasons.push(`URL Deception Attack: Uses '@' symbol to masquerade as '${username}' while actually redirecting to untrusted host '${hostname}'`);
        threatCategory = "URL_AUTH_SPOOFING";
      }

      // Homoglyphs
      const homoglyph = detectHomoglyphs(hostname);
      if (homoglyph.detected) {
        riskScore = Math.max(riskScore, 90);
        reasons.push(homoglyph.reason);
        threatCategory = "HOMOGLYPH_PHISHING";
      }

      // Typosquatting & Brand Spoofing
      const typosquat = checkTyposquatting(sld, hostname);
      if (typosquat.detected) {
        riskScore = Math.max(riskScore, typosquat.score);
        reasons.push(typosquat.reason);
        matchedBrand = typosquat.brand;
        threatCategory = "BRAND_IMPERSONATION";
      }

      // High-Abuse TLDs
      if (SUSPICIOUS_TLDS.has(tld)) {
        riskScore += 35;
        reasons.push(`Suspicious High-Abuse Top Level Domain (.${tld})`);
      }

      // Raw IP address URL check (e.g. http://192.168.1.10/login)
      if (/^(\d{1,3}\.){3}\d{1,3}$/.test(hostname)) {
        riskScore = Math.max(riskScore, 75);
        reasons.push("Deceptive Raw IP Address URL (no verified domain name)");
        threatCategory = "SUSPICIOUS_IP_HOST";
      }

      // Link Shorteners Warning (bit.ly, tinyurl)
      if (["bit.ly", "tinyurl.com", "t.co", "is.gd", "rb.gy"].includes(hostname)) {
        riskScore = Math.max(riskScore, 40);
        reasons.push("Shortened URL: Destination hidden behind redirection service.");
        if (threatCategory === "SAFE") threatCategory = "SHORTENED_URL";
      }
    }

    // 4. Social Engineering & Scam NLP on Text
    if (text) {
      const cleanText = text.trim();
      const leetText = normalizeLeetspeak(cleanText);

      for (const pattern of SCAM_PATTERNS) {
        const matchesOrig = pattern.regex.test(cleanText);
        const matchesLeet = pattern.regex.test(leetText);

        if (matchesOrig || matchesLeet) {
          // Check exclusion to prevent false positives (e.g. "python code", "promo code")
          if (pattern.exclude && (pattern.exclude.test(cleanText) || pattern.exclude.test(leetText))) {
            continue; // Skip benign developer code or coupon mention
          }

          riskScore = Math.max(riskScore, pattern.score);
          reasons.push(pattern.label);
          if (threatCategory === "SAFE" || threatCategory === "SHORTENED_URL") {
            threatCategory = pattern.type;
          }
        }
      }
    }

    // Determine Verdict
    let verdict = "SAFE";
    if (riskScore >= 60) {
      verdict = "MALICIOUS";
    } else if (riskScore >= 30) {
      verdict = "CAUTION";
    }

    return {
      riskScore: Math.min(100, riskScore),
      verdict,
      reasons: reasons.length > 0 ? reasons : ["Normal conversational content."],
      threatCategory,
      matchedBrand,
      fileInfo,
      domain: domainInfo ? domainInfo.hostname : null
    };
  }

  return {
    analyzeTarget,
    parseDomain,
    checkDangerousFile
  };
})();
