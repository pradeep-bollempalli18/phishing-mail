/**
 * PhishGuard AI — Frontend JavaScript
 * Handles user interactions, AJAX requests, and result rendering.
 */

// ─── Initialize Particles ───────────────────────────────────────────────
document.addEventListener("DOMContentLoaded", () => {
    createParticles();
    setupFileDropZone();
});

function createParticles() {
    const container = document.getElementById("particles");
    if (!container) return;
    const count = 25;
    for (let i = 0; i < count; i++) {
        const p = document.createElement("div");
        p.className = "particle";
        p.style.left = Math.random() * 100 + "%";
        p.style.animationDuration = (6 + Math.random() * 10) + "s";
        p.style.animationDelay = Math.random() * 8 + "s";
        p.style.width = (2 + Math.random() * 3) + "px";
        p.style.height = p.style.width;
        container.appendChild(p);
    }
}

// ─── Input Toggle ────────────────────────────────────────────────────────
function toggleInput(mode) {
    const textArea = document.getElementById("textInputArea");
    const fileArea = document.getElementById("fileInputArea");
    const btnText = document.getElementById("btnText");
    const btnFile = document.getElementById("btnFile");

    if (mode === "text") {
        textArea.classList.remove("d-none");
        fileArea.classList.add("d-none");
        btnText.classList.add("active");
        btnFile.classList.remove("active");
    } else {
        textArea.classList.add("d-none");
        fileArea.classList.remove("d-none");
        btnText.classList.remove("active");
        btnFile.classList.add("active");
    }
}

// ─── File Drop Zone ──────────────────────────────────────────────────────
function setupFileDropZone() {
    const dropZone = document.getElementById("dropZone");
    const fileInput = document.getElementById("emlFile");
    if (!dropZone || !fileInput) return;

    dropZone.addEventListener("dragover", (e) => {
        e.preventDefault();
        dropZone.classList.add("drag-over");
    });

    dropZone.addEventListener("dragleave", () => {
        dropZone.classList.remove("drag-over");
    });

    dropZone.addEventListener("drop", (e) => {
        e.preventDefault();
        dropZone.classList.remove("drag-over");
        if (e.dataTransfer.files.length) {
            fileInput.files = e.dataTransfer.files;
            showFileName(e.dataTransfer.files[0].name);
        }
    });

    fileInput.addEventListener("change", () => {
        if (fileInput.files.length) {
            showFileName(fileInput.files[0].name);
        }
    });
}

function showFileName(name) {
    const fileNameDiv = document.getElementById("fileName");
    const fileNameText = document.getElementById("fileNameText");
    fileNameDiv.classList.remove("d-none");
    fileNameText.textContent = name;
}

function clearFile(e) {
    e.stopPropagation();
    const fileInput = document.getElementById("emlFile");
    fileInput.value = "";
    document.getElementById("fileName").classList.add("d-none");
}

// ─── Analyze Email ───────────────────────────────────────────────────────
async function analyzeEmail() {
    const btnContent = document.getElementById("btnContent");
    const btnLoading = document.getElementById("btnLoading");
    const analyzeBtn = document.getElementById("analyzeBtn");
    const processingSection = document.getElementById("processingSection");
    const resultsSection = document.getElementById("resultsSection");

    // Hide previous results
    resultsSection.classList.add("d-none");

    // Check input
    const emailText = document.getElementById("emailText").value.trim();
    const emlFile = document.getElementById("emlFile").files[0];

    const isTextMode = !document.getElementById("textInputArea").classList.contains("d-none");

    if (isTextMode && !emailText) {
        showError("Please paste some email text to analyze.");
        return;
    }
    if (!isTextMode && !emlFile) {
        showError("Please upload a .eml file to analyze.");
        return;
    }

    // Show loading
    analyzeBtn.disabled = true;
    btnContent.classList.add("d-none");
    btnLoading.classList.remove("d-none");
    processingSection.classList.remove("d-none");

    // Animate steps
    resetSteps();
    await animateStep("step1", "Parsing...", 400);
    await animateStep("step2", "Extracting...", 350);
    await animateStep("step3", "Engineering...", 300);

    // Set step 4 to active
    setStepActive("step4", "Predicting...");

    try {
        // Build request
        let formData = new FormData();
        if (isTextMode) {
            formData.append("email_text", emailText);
        } else {
            formData.append("eml_file", emlFile);
        }

        const response = await fetch("/analyze", {
            method: "POST",
            body: formData,
        });

        const data = await response.json();

        if (!response.ok || data.error) {
            throw new Error(data.error || data.hint || "Analysis failed");
        }

        // Complete step 4
        setStepDone("step4");
        await sleep(300);

        // Render results
        renderResults(data);

    } catch (err) {
        showError(err.message);
        setStepActive("step4", "Failed");
    } finally {
        analyzeBtn.disabled = false;
        btnContent.classList.remove("d-none");
        btnLoading.classList.add("d-none");
    }
}

// ─── Step Animation ──────────────────────────────────────────────────────
function resetSteps() {
    for (let i = 1; i <= 4; i++) {
        const step = document.getElementById("step" + i);
        step.classList.remove("active", "done");
        step.querySelector(".step-status").textContent = "Waiting";
    }
}

function setStepActive(id, label) {
    const step = document.getElementById(id);
    step.classList.add("active");
    step.querySelector(".step-status").textContent = label || "Processing";
}

function setStepDone(id) {
    const step = document.getElementById(id);
    step.classList.remove("active");
    step.classList.add("done");
    step.querySelector(".step-status").textContent = "Complete";
}

async function animateStep(id, label, duration) {
    setStepActive(id, label);
    await sleep(duration);
    setStepDone(id);
}

function sleep(ms) {
    return new Promise(resolve => setTimeout(resolve, ms));
}

// ─── Render Results ──────────────────────────────────────────────────────
function renderResults(data) {
    const resultsSection = document.getElementById("resultsSection");
    resultsSection.classList.remove("d-none");

    // Scroll to results
    setTimeout(() => {
        resultsSection.scrollIntoView({ behavior: "smooth", block: "start" });
    }, 100);

    const prediction = data.prediction;
    const emailInfo = data.email_info;
    const observables = data.observables;
    const features = data.features;

    // ── Verdict ──
    const verdictCard = document.getElementById("verdictCard");
    const iconWrap = document.getElementById("verdictIconWrap");
    const icon = document.getElementById("verdictIcon");
    const label = document.getElementById("verdictLabel");
    const desc = document.getElementById("verdictDesc");
    const riskScore = document.getElementById("riskScoreValue");
    const meterFill = document.getElementById("riskMeterFill");

    // Reset classes
    iconWrap.className = "verdict-icon-wrap";
    icon.className = "bi";
    verdictCard.classList.add("slide-up");

    const prob = prediction.probability;

    if (prediction.verdict === "Safe") {
        iconWrap.classList.add("safe");
        icon.classList.add("bi-shield-check");
        label.textContent = "Safe Email";
        label.style.color = "var(--safe-green)";
        riskScore.style.color = "var(--safe-green)";
        meterFill.style.background = "var(--safe-green)";
    } else if (prediction.verdict === "Suspicious") {
        iconWrap.classList.add("suspicious");
        icon.classList.add("bi-exclamation-triangle");
        label.textContent = "Suspicious Email";
        label.style.color = "var(--suspicious-amber)";
        riskScore.style.color = "var(--suspicious-amber)";
        meterFill.style.background = "var(--suspicious-amber)";
    } else {
        iconWrap.classList.add("phishing");
        icon.classList.add("bi-shield-exclamation");
        label.textContent = "Phishing Detected";
        label.style.color = "var(--danger-red)";
        riskScore.style.color = "var(--danger-red)";
        meterFill.style.background = "linear-gradient(90deg, var(--suspicious-amber), var(--danger-red))";
    }

    // Show reasoning from prediction engine
    if (prediction.reasoning) {
        const reasonParts = prediction.reasoning.split(" | ");
        desc.innerHTML = reasonParts.map(r => `<span style="display:block;margin-bottom:2px;">• ${r}</span>`).join("");
    } else {
        desc.textContent = "Analysis complete.";
    }

    // Show ML vs Adjusted score if rule was applied
    if (prediction.rule_applied && prediction.ml_probability !== undefined) {
        const mlNote = document.createElement("div");
        mlNote.style.cssText = "font-size:0.75rem;color:var(--text-muted);margin-top:8px;font-family:var(--font-mono);";
        mlNote.textContent = `ML raw score: ${prediction.ml_probability}% → Adjusted: ${prob}% (rule: ${prediction.rule_applied})`;
        desc.appendChild(mlNote);
    }

    // Animate risk score
    animateCounter(riskScore, prob);
    setTimeout(() => {
        meterFill.style.width = prob + "%";
    }, 200);

    // ── Email Info ──
    document.getElementById("infoSender").textContent = emailInfo.sender || "N/A";
    document.getElementById("infoSubject").textContent = emailInfo.subject || "N/A";
    document.getElementById("infoPreview").textContent = emailInfo.body_preview || "N/A";

    // ── Observables ──
    renderList("urlList", observables.urls, "url");
    renderDomainList("domainList", observables.domains, observables.domain_analysis);
    renderList("ipList", observables.ips, "ip");
    document.getElementById("urlCountBadge").textContent = observables.urls.length;
    document.getElementById("domainCountBadge").textContent = observables.domains.length;
    document.getElementById("ipCountBadge").textContent = observables.ips.length;

    // ── Feature Grid ──
    renderFeatures(features);
}

function animateCounter(el, target) {
    let current = 0;
    const increment = target / 40;
    const timer = setInterval(() => {
        current += increment;
        if (current >= target) {
            current = target;
            clearInterval(timer);
        }
        el.textContent = current.toFixed(1) + "%";
    }, 30);
}

function renderList(containerId, items, type) {
    const container = document.getElementById(containerId);
    container.innerHTML = "";

    if (!items || items.length === 0) {
        container.innerHTML = '<span class="text-muted" style="font-size:0.82rem;">None detected</span>';
        return;
    }

    items.forEach(item => {
        const div = document.createElement("div");
        div.className = "indicator-item" + (type === "ip" ? " danger" : "");
        div.textContent = item;
        container.appendChild(div);
    });
}

function renderDomainList(containerId, domains, domainAnalysis) {
    const container = document.getElementById(containerId);
    container.innerHTML = "";

    if (!domains || domains.length === 0) {
        container.innerHTML = '<span class="text-muted" style="font-size:0.82rem;">None detected</span>';
        return;
    }

    const trusted = (domainAnalysis && domainAnalysis.trusted) || [];
    const suspicious = (domainAnalysis && domainAnalysis.suspicious) || [];
    const details = (domainAnalysis && domainAnalysis.details) || [];

    domains.forEach(domain => {
        const div = document.createElement("div");
        const isTrusted = trusted.includes(domain);
        const isSuspicious = suspicious.includes(domain);

        if (isTrusted) {
            div.className = "indicator-item";
            div.style.borderLeftColor = "var(--safe-green)";
            div.innerHTML = `${domain} <span style="background:rgba(0,230,118,0.15);color:var(--safe-green);padding:2px 8px;border-radius:4px;font-size:0.7rem;margin-left:8px;font-weight:600;">✓ TRUSTED</span>`;
        } else if (isSuspicious) {
            div.className = "indicator-item danger";
            // Find flags for this domain
            const detail = details.find(d => d.domain === domain);
            const flagText = detail && detail.flags ? detail.flags[0] : "Suspicious pattern";
            div.innerHTML = `${domain} <span style="background:rgba(255,23,68,0.15);color:var(--danger-red);padding:2px 8px;border-radius:4px;font-size:0.7rem;margin-left:8px;font-weight:600;">⚠ SUSPICIOUS</span><br><span style="font-size:0.68rem;color:var(--text-muted);">${flagText}</span>`;
        } else {
            div.className = "indicator-item";
            div.textContent = domain;
        }

        container.appendChild(div);
    });
}

function renderFeatures(features) {
    const grid = document.getElementById("featureGrid");
    grid.innerHTML = "";

    const featureMap = [
        { key: "number_of_urls", label: "URLs Found", icon: "🔗", danger: v => v > 2 },
        { key: "avg_url_length", label: "Avg URL Length", icon: "📏", danger: v => v > 60 },
        { key: "presence_of_ip_in_url", label: "IP in URL", icon: "⚠️", danger: v => v === true },
        { key: "number_of_suspicious_words", label: "Suspicious Words", icon: "🚨", danger: v => v > 3 },
        { key: "number_of_special_characters", label: "Special Characters", icon: "🔣", danger: v => v > 50 },
        { key: "email_length", label: "Email Length", icon: "📝", danger: () => false },
        { key: "number_of_digits", label: "Digit Count", icon: "🔢", danger: v => v > 30 },
        { key: "has_html_tags", label: "HTML Tags", icon: "🌐", danger: v => v === true },
        { key: "number_of_exclamation_marks", label: "Exclamation Marks", icon: "❗", danger: v => v > 3 },
        { key: "number_of_uppercase_words", label: "UPPERCASE Words", icon: "🔠", danger: v => v > 5 },
        { key: "sender_domain_mismatch", label: "Sender Mismatch", icon: "🎭", danger: v => v === true },
        { key: "url_to_text_ratio", label: "URL/Text Ratio", icon: "📊", danger: v => v > 0.05 },
    ];

    featureMap.forEach(fm => {
        let value = features[fm.key];
        const isDanger = fm.danger(value);

        // Format display value
        let displayValue;
        if (typeof value === "boolean") {
            displayValue = value ? "Yes" : "No";
        } else if (typeof value === "number") {
            displayValue = value.toLocaleString();
        } else {
            displayValue = String(value);
        }

        const tile = document.createElement("div");
        tile.className = "feature-tile" + (isDanger ? " highlight" : "");
        tile.innerHTML = `
            <div class="feature-label">${fm.icon} ${fm.label}</div>
            <div class="feature-value">${displayValue}</div>
        `;

        grid.appendChild(tile);
    });

    // Add suspicious words found
    if (features.suspicious_words_found && features.suspicious_words_found.length > 0) {
        const tile = document.createElement("div");
        tile.className = "feature-tile highlight";
        tile.style.gridColumn = "1 / -1";
        tile.innerHTML = `
            <div class="feature-label">🚩 Suspicious Words Detected</div>
            <div class="feature-value" style="font-size: 0.85rem; word-break: break-word;">
                ${features.suspicious_words_found.map(w => 
                    `<span style="background:rgba(255,23,68,0.15);padding:3px 8px;border-radius:4px;margin:2px;display:inline-block;font-size:0.78rem;">${w}</span>`
                ).join("")}
            </div>
        `;
        grid.appendChild(tile);
    }
}

// ─── Error Toast ─────────────────────────────────────────────────────────
function showError(message) {
    document.getElementById("errorMessage").textContent = message;
    const toast = new bootstrap.Toast(document.getElementById("errorToast"), {
        autohide: true,
        delay: 6000,
    });
    toast.show();
}

// ─── Reset ───────────────────────────────────────────────────────────────
function resetAnalysis() {
    document.getElementById("resultsSection").classList.add("d-none");
    document.getElementById("processingSection").classList.add("d-none");
    document.getElementById("emailText").value = "";
    clearFile(new Event("click"));
    resetSteps();
    
    // Reset risk meter
    document.getElementById("riskMeterFill").style.width = "0%";
    document.getElementById("riskScoreValue").textContent = "0%";

    // Scroll to top
    document.getElementById("hero").scrollIntoView({ behavior: "smooth" });
}
