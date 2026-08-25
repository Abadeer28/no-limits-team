/**
 * Fieldglass detection engine.
 * Pure heuristic analysis — everything runs locally, nothing is transmitted.
 * This is a deliberately transparent, explainable rule set: every finding
 * can point at the exact substring that triggered it.
 */

const Engine = (() => {

  // Brands most commonly impersonated — used for lookalike-domain checks.
  const WATCHED_BRANDS = [
    "google", "microsoft", "apple", "amazon", "paypal", "netflix", "facebook",
    "instagram", "bankofamerica", "wellsfargo", "chase", "dhl", "fedex", "usps",
    "irs", "linkedin", "dropbox", "docusign", "coinbase", "binance", "outlook",
    "office365", "adobe", "americanexpress", "citibank", "hsbc"
  ];

  const SUSPICIOUS_TLDS = [
    "zip", "mov", "top", "xyz", "click", "gq", "tk", "ml", "cf", "ga", "work",
    "party", "review", "country", "kim", "cricket", "science", "loan", "men"
  ];

  const URL_SHORTENERS = [
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy"
  ];

  const URGENCY_PHRASES = [
    "act now", "act immediately", "urgent action", "verify your account",
    "your account will be", "suspended", "unusual activity", "confirm your identity",
    "click here immediately", "limited time", "within 24 hours", "within 48 hours",
    "final notice", "immediate action required", "your account has been locked",
    "unauthorized access", "avoid suspension", "expires today", "failure to comply",
    "restricted", "reactivate", "security alert", "payment failed", "update your billing",
    "confirm your password", "validate your account"
  ];

  const CREDENTIAL_BAIT = [
    "enter your password", "confirm your password", "ssn", "social security number",
    "credit card number", "cvv", "pin number", "login credentials", "verify your identity",
    "banking details", "wire transfer", "gift card", "itunes card", "google play card",
    "bitcoin", "crypto wallet", "seed phrase", "one-time code", "otp", "2fa code"
  ];

  const GENERIC_GREETINGS = [
    "dear customer", "dear user", "dear valued customer", "dear account holder",
    "dear sir/madam", "dear member", "valued client"
  ];

  // ---- helpers -------------------------------------------------------

  function normalize(str) { return str.trim(); }

  function extractUrls(text) {
    const re = /\b((?:https?:\/\/|www\.)[^\s<>"')\]]+|[a-z0-9-]+\.[a-z]{2,}(?:\/[^\s<>"')\]]*)?)/gi;
    const matches = text.match(re) || [];
    return [...new Set(matches)];
  }

  function safeParseUrl(raw) {
    let candidate = raw.trim();
    if (!/^https?:\/\//i.test(candidate)) candidate = "http://" + candidate;
    try { return new URL(candidate); } catch { return null; }
  }

  function levenshtein(a, b) {
    const dp = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)]);
    for (let j = 0; j <= b.length; j++) dp[0][j] = j;
    for (let i = 1; i <= a.length; i++) {
      for (let j = 1; j <= b.length; j++) {
        dp[i][j] = a[i - 1] === b[j - 1]
          ? dp[i - 1][j - 1]
          : 1 + Math.min(dp[i - 1][j - 1], dp[i - 1][j], dp[i][j - 1]);
      }
    }
    return dp[a.length][b.length];
  }

  function countChar(str, ch) {
    return (str.match(new RegExp("\\" + ch, "g")) || []).length;
  }

  // detect punycode / mixed-script homoglyph tricks
  function hasHomoglyphRisk(host) {
    if (host.startsWith("xn--")) return true;
    // mixed Latin + Cyrillic/Greek lookalikes
    const hasCyrillic = /[\u0400-\u04FF]/.test(host);
    const hasLatin = /[a-z]/i.test(host);
    return hasCyrillic && hasLatin;
  }

  // ---- URL analysis ----------------------------------------------------

  function analyzeUrl(rawUrl) {
    const findings = [];
    const parsed = safeParseUrl(rawUrl);

    if (!parsed) {
      findings.push({
        severity: "high",
        title: "Could not be parsed as a valid link",
        detail: "The text doesn't resolve into a well-formed URL, which itself is worth a second look.",
        match: rawUrl
      });
      return { findings, score: 70, host: null };
    }

    const host = parsed.hostname.toLowerCase();
    const fullHref = parsed.href;
    let score = 4; // baseline — every link gets a small amount of scrutiny

    // 1. IP address as host
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
      findings.push({
        severity: "high",
        title: "Raw IP address instead of a domain",
        detail: "Legitimate services almost never send you to a bare IP address. This is a common way to dodge domain-reputation checks.",
        match: host
      });
      score += 30;
    }

    // 2. punycode / homoglyph
    if (hasHomoglyphRisk(host)) {
      findings.push({
        severity: "high",
        title: "Encoded or mixed-script domain",
        detail: "The domain uses punycode or mixes alphabets — a classic way to spell a trusted name with look-alike characters.",
        match: host
      });
      score += 28;
    }

    // 3. @ symbol trick (browser ignores everything before @)
    if (rawUrl.includes("@") && parsed.username) {
      findings.push({
        severity: "high",
        title: "\"@\" trick in the address",
        detail: "Everything before the @ is cosmetic — browsers only route to what comes after it. This is used to make the address bar show a trusted name.",
        match: rawUrl.split("@")[0] + "@"
      });
      score += 25;
    }

    // 4. Excessive subdomains (e.g. secure.login.verify.paypal.com.xyz.ru)
    const subdomainDepth = host.split(".").length - 2;
    if (subdomainDepth >= 3) {
      findings.push({
        severity: "medium",
        title: "Unusually deep subdomain chain",
        detail: `"${host}" stacks ${subdomainDepth + 2} labels — often used to bury the real domain at the end where it's easy to miss.`,
        match: host
      });
      score += 16;
    }

    // 5. brand name appears but isn't the actual registered domain
    const hostRoot = host.replace(/^www\./, "");
    const labels = hostRoot.split(".");
    const registrable = labels.length >= 2 ? labels.slice(-2).join(".") : hostRoot;
    for (const brand of WATCHED_BRANDS) {
      const brandPresent = hostRoot.includes(brand);
      const isActuallyBrandDomain = registrable === `${brand}.com` || registrable.startsWith(`${brand}.`);
      if (brandPresent && !isActuallyBrandDomain) {
        findings.push({
          severity: "high",
          title: `"${brand}" appears, but this isn't ${brand}'s domain`,
          detail: `The name "${brand}" shows up in the address to build trust, but the actual registered domain is "${registrable}" — a different, unaffiliated site.`,
          match: hostRoot
        });
        score += 32;
        break;
      }
    }

    // 6. Levenshtein-near brand match (typosquat), only if not already flagged above
    if (score < 30) {
      const domainLabel = registrable.replace(/\.(com|net|org|co)$/, "");
      // also test just the leading segment before a hyphen, since "amaz0n-orders" should
      // still compare against "amazon" rather than the whole hyphenated string
      const leadSegment = domainLabel.split("-")[0];
      for (const brand of WATCHED_BRANDS) {
        const distFull = levenshtein(domainLabel, brand);
        const distLead = levenshtein(leadSegment, brand);
        const dist = Math.min(distFull, distLead);
        if (dist > 0 && dist <= 2 && leadSegment.length > 3) {
          findings.push({
            severity: "high",
            title: "Looks like a misspelled brand name",
            detail: `"${registrable}" is one or two characters off from "${brand}.com" — a typosquat designed to catch quick glances.`,
            match: registrable
          });
          score += 27;
          break;
        }
      }
    }

    // 7. suspicious TLD
    const tld = labels[labels.length - 1];
    if (SUSPICIOUS_TLDS.includes(tld)) {
      findings.push({
        severity: "medium",
        title: `Uncommon top-level domain (.${tld})`,
        detail: "Not a red flag on its own, but this TLD is disproportionately used in phishing and malware campaigns because it's cheap and loosely policed.",
        match: `.${tld}`
      });
      score += 12;
    }

    // 8. URL shortener
    if (URL_SHORTENERS.some(s => host === s || host.endsWith("." + s))) {
      findings.push({
        severity: "medium",
        title: "Shortened link",
        detail: "Shorteners hide the real destination until after you click. Not inherently malicious, but it removes your ability to check the domain first.",
        match: host
      });
      score += 14;
    }

    // 9. excessive hyphens in domain
    const hyphenCount = countChar(hostRoot, "-");
    if (hyphenCount >= 2) {
      findings.push({
        severity: "medium",
        title: "Multiple hyphens in the domain",
        detail: "Strings like \"secure-account-verify-login\" are cheap to register and are a common way to pack trust-signal words into a fake domain.",
        match: hostRoot
      });
      score += 10;
    }

    // 10. no HTTPS
    if (parsed.protocol !== "https:") {
      findings.push({
        severity: "low",
        title: "Not using a secure connection",
        detail: "The link uses plain HTTP. Most legitimate login and payment pages use HTTPS — its absence isn't proof of phishing, but it removes a basic layer of trust.",
        match: parsed.protocol + "//"
      });
      score += 8;
    }

    // 11. login/verify keywords in path stacked with a non-brand domain
    const pathAndQuery = (parsed.pathname + parsed.search).toLowerCase();
    const bait = ["login", "verify", "secure", "update", "confirm", "account", "signin", "billing"];
    const hits = bait.filter(w => pathAndQuery.includes(w));
    if (hits.length >= 2) {
      findings.push({
        severity: "low",
        title: "Stacked trust-signal keywords in the path",
        detail: `Words like "${hits.slice(0,3).join('", "')}" are piled into the URL path — a pattern used to look official even on an unrelated domain.`,
        match: hits[0]
      });
      score += 9;
    }

    // 12. extremely long URL (obfuscation)
    if (fullHref.length > 120) {
      findings.push({
        severity: "low",
        title: "Unusually long address",
        detail: "Long, parameter-heavy URLs are sometimes used to bury the real destination or evade quick visual inspection.",
        match: fullHref.slice(0, 40) + "…"
      });
      score += 6;
    }

    return { findings, score: Math.min(score, 99), host: hostRoot };
  }

  // ---- Email text analysis ---------------------------------------------

  function analyzeEmailText(text) {
    const findings = [];
    let score = 3;
    const lower = text.toLowerCase();

    // urgency / pressure language
    const urgencyHits = URGENCY_PHRASES.filter(p => lower.includes(p));
    if (urgencyHits.length) {
      findings.push({
        severity: urgencyHits.length >= 3 ? "high" : "medium",
        title: `Pressure language (${urgencyHits.length} phrase${urgencyHits.length > 1 ? "s" : ""})`,
        detail: `Phrases like "${urgencyHits.slice(0, 3).join('", "')}" are designed to trigger a fast, unconsidered reaction instead of a careful one.`,
        match: urgencyHits[0]
      });
      score += Math.min(urgencyHits.length * 9, 30);
    }

    // credential / payment bait
    const credHits = CREDENTIAL_BAIT.filter(p => lower.includes(p));
    if (credHits.length) {
      findings.push({
        severity: "high",
        title: "Asks for credentials, payment, or a one-time code",
        detail: `Requests involving "${credHits.slice(0, 2).join('", "')}" — legitimate organizations essentially never ask for this by email.`,
        match: credHits[0]
      });
      score += Math.min(credHits.length * 12, 34);
    }

    // generic greeting
    const greetingHit = GENERIC_GREETINGS.find(g => lower.includes(g));
    if (greetingHit) {
      findings.push({
        severity: "low",
        title: "Generic greeting, not your name",
        detail: `"${greetingHit}" suggests a mass-sent message rather than something your bank or provider — who already knows your name — would write.`,
        match: greetingHit
      });
      score += 8;
    }

    // mismatched / disguised link text — "Click here" hyperlinked to a different domain
    // (in plain text we approximate by checking for bracketed or "click here"-style CTAs near a URL)
    if (/click here|log in now|verify now|update now|confirm now/i.test(text)) {
      findings.push({
        severity: "low",
        title: "Vague call-to-action link text",
        detail: "\"Click here\" style links are used to avoid showing the real destination in the link text itself.",
        match: (text.match(/click here|log in now|verify now|update now|confirm now/i) || [""])[0]
      });
      score += 7;
    }

    // embedded URLs get analyzed too, folded into the same report
    const urls = extractUrls(text);
    let worstUrlFinding = null;
    let urlBonus = 0;
    for (const u of urls.slice(0, 5)) {
      const res = analyzeUrl(u);
      if (res.findings.length) {
        urlBonus = Math.max(urlBonus, res.score * 0.5);
        for (const f of res.findings.slice(0, 2)) {
          findings.push({ ...f, title: `In embedded link: ${f.title}` });
        }
      }
    }
    score += urlBonus;

    // attachment bait
    if (/\.(exe|scr|zip|js|hta|vbs)\b/i.test(text) || /open the attach/i.test(lower)) {
      findings.push({
        severity: "medium",
        title: "References a risky attachment type",
        detail: "Executable or script-like attachments are a common payload delivery method — treat any unexpected attachment of this kind as hostile until proven otherwise.",
        match: (text.match(/\.(exe|scr|zip|js|hta|vbs)\b/i) || ["attachment"])[0]
      });
      score += 15;
    }

    // spoofed sender pattern like "PayPal <support@random-domain.ru>"
    const senderMatch = text.match(/["']?([A-Za-z][\w .]{1,30})["']?\s*<([^>]+@[^>]+)>/);
    if (senderMatch) {
      const displayName = senderMatch[1].toLowerCase();
      const senderDomain = (senderMatch[2].split("@")[1] || "").toLowerCase();
      for (const brand of WATCHED_BRANDS) {
        if (displayName.includes(brand) && senderDomain && !senderDomain.includes(brand)) {
          findings.push({
            severity: "high",
            title: "Display name doesn't match the sending domain",
            detail: `The sender is shown as "${senderMatch[1]}" but actually comes from "${senderDomain}" — display names are free-text and trivial to fake.`,
            match: senderMatch[0]
          });
          score += 26;
          break;
        }
      }
    }

    return { findings, score: Math.min(score, 99), urls };
  }

  // ---- verdict banding ---------------------------------------------------

  function bandFor(score) {
    if (score >= 55) return { level: "high", label: "High risk", sub: "Multiple strong phishing indicators. Don't click, reply, or enter any information." };
    if (score >= 28) return { level: "medium", label: "Worth caution", sub: "Some signals are present. Verify through an official channel before acting." };
    if (score >= 10) return { level: "low", label: "Minor signals", sub: "Nothing conclusive, but a couple of small flags. Stay alert." };
    return { level: "clear", label: "No signals found", sub: "Fieldglass didn't catch anything — that's not a guarantee, so trust your judgment too." };
  }

  return { analyzeUrl, analyzeEmailText, extractUrls, bandFor, safeParseUrl };
})();