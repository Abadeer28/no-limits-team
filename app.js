(() => {
  "use strict";

  /* ===================== HERO INSPECTOR ===================== */

  const inputField = document.getElementById("inputField");
  const inspectBtn = document.getElementById("inspectBtn");
  const sampleBtn = document.getElementById("sampleBtn");
  const scanline = document.getElementById("scanline");
  const report = document.getElementById("report");
  const verdict = document.getElementById("verdict");
  const verdictLabel = document.getElementById("verdictLabel");
  const verdictSub = document.getElementById("verdictSub");
  const verdictScore = document.getElementById("verdictScore");
  const ringFill = document.getElementById("ringFill");
  const annotatedText = document.getElementById("annotatedText");
  const findingsWrap = document.getElementById("findings");
  const charCount = document.getElementById("charCount");
  const deskTabs = document.querySelectorAll(".desk__tab");
  const deskHint = document.getElementById("deskHint");
  const caseNumberEl = document.getElementById("caseNumber");

  let mode = "url";

  const HINTS = {
    url: "Paste a URL to examine it",
    email: "Paste the full email text, including sender line if you have it"
  };
  const PLACEHOLDERS = {
    url: "https://accounts-google-secure.verify-login.com/signin",
    email: '"PayPal Support" <service@paypa1-alerts.com>\n\nDear valued customer, we detected unusual activity on your account. Verify your identity within 24 hours or your account will be suspended. Click here to confirm your password: http://paypal.com.verify-secure.info/login'
  };

  deskTabs.forEach(tab => {
    tab.addEventListener("click", () => {
      deskTabs.forEach(t => t.classList.remove("is-active"));
      tab.classList.add("is-active");
      mode = tab.dataset.mode;
      deskHint.textContent = HINTS[mode];
      inputField.placeholder = PLACEHOLDERS[mode];
      inputField.rows = mode === "email" ? 5 : 3;
    });
  });

  inputField.addEventListener("input", () => {
    const len = inputField.value.length;
    charCount.textContent = len ? `${len} characters` : "";
  });

  // ticking case number for a "live desk" feel
  (function tickCaseNumber() {
    let base = 10482;
    caseNumberEl.textContent = base.toLocaleString();
    setInterval(() => {
      base += Math.random() < 0.5 ? 1 : 0;
      caseNumberEl.textContent = base.toLocaleString();
    }, 5000 + Math.random() * 4000);
  })();

  function escapeHtml(str) {
    return str.replace(/[&<>"']/g, ch => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
    }[ch]));
  }

  function buildAnnotatedHtml(text, findings) {
    // Collect unique, non-empty match strings, longest first so nested matches don't break.
    const matches = [...new Set(findings.map(f => f.match).filter(Boolean))]
      .sort((a, b) => b.length - a.length);

    if (!matches.length) return escapeHtml(text);

    // Map each match to its worst severity for styling.
    const sevByMatch = {};
    const order = { high: 3, medium: 2, low: 1 };
    findings.forEach(f => {
      if (!f.match) return;
      const cur = sevByMatch[f.match];
      if (!cur || order[f.severity] > order[cur]) sevByMatch[f.match] = f.severity;
    });

    let escaped = escapeHtml(text);
    matches.forEach((m, i) => {
      const token = `@@MARK${i}@@`;
      const esc = escapeHtml(m);
      // case-insensitive search, but preserve the original casing found in the text
      const idx = escaped.toLowerCase().indexOf(esc.toLowerCase());
      if (idx === -1) return;
      const actual = escaped.slice(idx, idx + esc.length);
      escaped = escaped.slice(0, idx) + token + actual + `@@END${i}@@` + escaped.slice(idx + esc.length);
    });
    matches.forEach((m, i) => {
      const sev = sevByMatch[m];
      escaped = escaped
        .replace(`@@MARK${i}@@`, `<mark class="sev-${sev}">`)
        .replace(`@@END${i}@@`, `</mark>`);
    });
    return escaped;
  }

  function renderFindings(findings) {
    findingsWrap.innerHTML = "";
    if (!findings.length) {
      findingsWrap.innerHTML = `<div class="report__findings--empty">No specific indicators matched. That's a good sign — but stay cautious with anything requesting personal information.</div>`;
      return;
    }
    const order = { high: 0, medium: 1, low: 2 };
    const sorted = [...findings].sort((a, b) => order[a.severity] - order[b.severity]);
    sorted.forEach((f, i) => {
      const el = document.createElement("div");
      el.className = "finding";
      el.dataset.severity = f.severity;
      el.style.animationDelay = `${i * 70}ms`;
      el.innerHTML = `
        <span class="finding__badge">${f.severity}</span>
        <div>
          <div class="finding__title">${escapeHtml(f.title)}</div>
          <div class="finding__detail">${escapeHtml(f.detail)}</div>
        </div>`;
      findingsWrap.appendChild(el);
    });
  }

  function runInspection() {
    const raw = inputField.value.trim();
    if (!raw) {
      inputField.focus();
      inputField.classList.add("is-shaking");
      setTimeout(() => inputField.classList.remove("is-shaking"), 400);
      return;
    }

    inspectBtn.disabled = true;
    const iconEl = inspectBtn.querySelector(".btn__icon");
    const labelEl = inspectBtn.querySelector(".btn__label");
    iconEl.classList.add("is-spinning");
    labelEl.textContent = "Inspecting…";
    scanline.classList.add("is-scanning");

    setTimeout(() => {
      let result, textForAnnotation;
      if (mode === "url") {
        result = Engine.analyzeUrl(raw);
        textForAnnotation = raw;
      } else {
        result = Engine.analyzeEmailText(raw);
        textForAnnotation = raw;
      }

      const band = Engine.bandFor(result.score);

      report.hidden = false;
      report.style.animation = "none";
      void report.offsetWidth;
      report.style.animation = "";

      verdict.dataset.level = band.level;
      verdictLabel.textContent = band.label;
      verdictSub.textContent = band.sub;
      verdictScore.textContent = result.score;

      const circumference = 327;
      const offset = circumference - (result.score / 100) * circumference;
      const colorMap = { high: "#C9432B", medium: "#D89A3E", low: "#D89A3E", clear: "#3E8F73" };
      ringFill.style.stroke = colorMap[band.level];
      requestAnimationFrame(() => { ringFill.style.strokeDashoffset = offset; });

      annotatedText.innerHTML = buildAnnotatedHtml(textForAnnotation, result.findings);
      renderFindings(result.findings);

      inspectBtn.disabled = false;
      iconEl.classList.remove("is-spinning");
      labelEl.textContent = "Inspect";
      scanline.classList.remove("is-scanning");

      report.scrollIntoView({ behavior: "smooth", block: "nearest" });
    }, 950);
  }

  inspectBtn.addEventListener("click", runInspection);
  inputField.addEventListener("keydown", e => {
    if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) runInspection();
  });

  const SAMPLES = [
    { mode: "url", text: "http://secure-appleid.com-verify-account.top/signin" },
    { mode: "email", text: '"Microsoft Account Team" <no-reply@micros0ft-security.com>\n\nDear customer, unusual sign-in activity was detected. Your account has been locked. Confirm your password within 24 hours to avoid suspension. Click here to verify now: http://outlook-office365.verify-id.click/restore' },
    { mode: "url", text: "https://www.dropbox.com/s/a1b2c3d4/quarterly-report.pdf" },
    { mode: "url", text: "http://192.168.44.201/wp-admin/paypal/login.php?cmd=_verify" }
  ];
  let sampleIdx = 0;
  sampleBtn.addEventListener("click", () => {
    const s = SAMPLES[sampleIdx % SAMPLES.length];
    sampleIdx++;
    const tab = [...deskTabs].find(t => t.dataset.mode === s.mode);
    tab.click();
    inputField.value = s.text;
    inputField.dispatchEvent(new Event("input"));
    runInspection();
  });

  /* ===================== FIELD GUIDE (tells) ===================== */

  const TELLS = [
    {
      title: "Lookalike domains",
      body: "One or two characters swapped, added, or dropped from a brand's real domain.",
      example: "accoud-goog1e.com"
    },
    {
      title: "Urgency and threats",
      body: "Pressure to act in minutes or hours short-circuits careful thinking.",
      example: '"suspended within 24 hours"'
    },
    {
      title: "Mismatched sender",
      body: "A trusted display name hiding an unrelated sending domain.",
      example: '"Apple Support" <no-reply@id-apples.ru>'
    },
    {
      title: "Requests for secrets",
      body: "Passwords, one-time codes, and card numbers — real providers don't ask by email.",
      example: '"confirm your password to continue"'
    },
    {
      title: "Generic greetings",
      body: "Mass phishing rarely knows your real name.",
      example: '"Dear valued customer"'
    },
    {
      title: "The @ address trick",
      body: "Browsers route to whatever follows the @ — everything before it is just decoration.",
      example: "google.com@evil-login.net"
    },
    {
      title: "Disguised link text",
      body: "The visible words and the actual destination can be two entirely different things.",
      example: '"Click here" → hides the real URL'
    }
  ];

  const tellsGrid = document.getElementById("tellsGrid");
  tellsGrid.innerHTML = TELLS.map((t, i) => `
    <div class="tell-card">
      <span class="tell-card__num">${String(i + 1).padStart(2, "0")}</span>
      <h3>${t.title}</h3>
      <p>${t.body}</p>
      <span class="tell-card__example">${escapeHtmlText(t.example)}</span>
    </div>
  `).join("");

  function escapeHtmlText(str) {
    return str.replace(/[&<>"']/g, ch => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
    }[ch]));
  }

  const revealObserver = new IntersectionObserver((entries) => {
    entries.forEach(entry => {
      if (entry.isIntersecting) {
        entry.target.classList.add("is-visible");
        revealObserver.unobserve(entry.target);
      }
    });
  }, { threshold: 0.15 });

  document.querySelectorAll(".tell-card").forEach((card, i) => {
    card.style.transitionDelay = `${(i % 4) * 70}ms`;
    revealObserver.observe(card);
  });

  /* ===================== DRILL (quiz game) ===================== */

  const DRILL_ITEMS = [
    {
      text: "https://www.wellsfargo.com/checking-savings/",
      isPhish: false,
      explain: "Correctly spelled, exact registered domain of the real bank. This is legitimate."
    },
    {
      text: '"Netflix" <billing@netflix-account-update.info>\n\nYour payment failed. Update your billing information within 48 hours or lose access.',
      isPhish: true,
      explain: "Sender domain isn't netflix.com, plus classic urgency and a billing-update request."
    },
    {
      text: "https://github.com/anthropics/claude-code",
      isPhish: false,
      explain: "Standard github.com domain, no suspicious path elements. Legitimate."
    },
    {
      text: "http://amaz0n-orders.com/track?id=88213",
      isPhish: true,
      explain: 'The zero-for-o swap ("amaz0n") is a textbook typosquat, paired with an unrelated domain.'
    },
    {
      text: 'Dear Member, we noticed unusual activity. Verify your identity immediately by entering your SSN and password at the link below to avoid permanent suspension.',
      isPhish: true,
      explain: "Generic greeting, urgency, and a direct request for a Social Security number — three tells at once."
    },
    {
      text: "https://docs.google.com/document/d/1a2B3c4D5e6F7g8H/edit",
      isPhish: false,
      explain: "A normal Google Docs share link on the real docs.google.com domain."
    },
    {
      text: '"IT Helpdesk" <it-support@yourcompany-mail-verify.com>\n\nYour mailbox is full. Click here immediately to avoid losing emails: http://mail-quota-fix.click/restore',
      isPhish: true,
      explain: "Off-brand sending domain, fake urgency about mailbox quota, and a shortener-style link path."
    }
  ];

  // shuffle a shallow copy for replay variety
  function shuffled(arr) {
    const a = [...arr];
    for (let i = a.length - 1; i > 0; i--) {
      const j = Math.floor(Math.random() * (i + 1));
      [a[i], a[j]] = [a[j], a[i]];
    }
    return a;
  }

  const drillSample = document.getElementById("drillSample");
  const drillPhish = document.getElementById("drillPhish");
  const drillSafe = document.getElementById("drillSafe");
  const drillFeedback = document.getElementById("drillFeedback");
  const drillCard = document.getElementById("drillCard");
  const drillScoreEl = document.getElementById("drillScore");
  const drillProgressFill = document.getElementById("drillProgressFill");

  let deck = shuffled(DRILL_ITEMS);
  let dIndex = 0;
  let dCorrect = 0;
  let answered = false;

  function loadDrillItem() {
    answered = false;
    drillFeedback.hidden = true;
    drillPhish.disabled = false;
    drillSafe.disabled = false;
    drillProgressFill.style.width = `${(dIndex / deck.length) * 100}%`;
    drillScoreEl.textContent = `Score: ${dCorrect} / ${dIndex}`;

    if (dIndex >= deck.length) {
      drillProgressFill.style.width = `100%`;
      drillCard.innerHTML = `
        <div class="drill__done">
          <div class="drill__done-score">${dCorrect} / ${deck.length}</div>
          <div class="drill__done-msg">${dCorrect === deck.length ? "Sharp eye — a perfect run." : "Solid work. The patterns get easier to spot with practice."}</div>
          <button class="btn btn--primary" id="drillReplay" type="button">
            <span class="btn__label">Run it again</span>
          </button>
        </div>`;
      document.getElementById("drillReplay").addEventListener("click", () => {
        deck = shuffled(DRILL_ITEMS);
        dIndex = 0; dCorrect = 0;
        drillCard.innerHTML = `
          <div class="drill__sample" id="drillSample"></div>
          <div class="drill__buttons">
            <button class="btn btn--danger" id="drillPhish" type="button">Phishing</button>
            <button class="btn btn--safe" id="drillSafe" type="button">Legitimate</button>
          </div>
          <div class="drill__feedback" id="drillFeedback" hidden></div>`;
        bindDrillButtons();
        loadDrillItem();
      });
      return;
    }

    const item = deck[dIndex];
    drillSample.textContent = item.text;
    drillSample.style.animation = "none";
    void drillSample.offsetWidth;
    drillSample.style.animation = "";
  }

  function answerDrill(userSaysPhish) {
    if (answered) return;
    answered = true;
    const item = deck[dIndex];
    const correct = userSaysPhish === item.isPhish;
    if (correct) dCorrect++;

    drillPhish.disabled = true;
    drillSafe.disabled = true;

    const feedbackEl = document.getElementById("drillFeedback");
    feedbackEl.hidden = false;
    feedbackEl.dataset.correct = String(correct);
    feedbackEl.innerHTML = `<strong>${correct ? "Correct." : `Not quite — this was ${item.isPhish ? "phishing" : "legitimate"}.`}</strong>${item.explain}`;

    if (!correct) {
      drillCard.classList.add("is-shaking");
      setTimeout(() => drillCard.classList.remove("is-shaking"), 400);
    }

    setTimeout(() => {
      dIndex++;
      loadDrillItem();
    }, 2200);
  }

  function bindDrillButtons() {
    document.getElementById("drillPhish").addEventListener("click", () => answerDrill(true));
    document.getElementById("drillSafe").addEventListener("click", () => answerDrill(false));
  }
  bindDrillButtons();
  loadDrillItem();

})();