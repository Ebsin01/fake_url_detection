// Theme toggle initialization
const themeToggle = document.getElementById('themeToggle');
function applyTheme(theme) {
    if (theme === 'light') {
        document.body.setAttribute('data-theme', 'light');
        if (themeToggle) themeToggle.textContent = '🌞';
    } else {
        document.body.removeAttribute('data-theme');
        if (themeToggle) themeToggle.textContent = '🌙';
    }
    try { localStorage.setItem('theme', theme); } catch (e) { /* ignore */ }
}

(function initTheme() {
    const saved = (() => { try { return localStorage.getItem('theme'); } catch (e) { return null; }})();
    const prefersLight = window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches;
    const theme = saved || (prefersLight ? 'light' : 'dark');
    applyTheme(theme);
    if (themeToggle) {
        themeToggle.addEventListener('click', () => {
            const current = document.body.getAttribute('data-theme') === 'light' ? 'light' : 'dark';
            applyTheme(current === 'light' ? 'dark' : 'light');
        });
    }
})();

// Main app JS (moved from inline script in index.html)
const urlInput = document.getElementById('urlInput');
const analyzeBtn = document.getElementById('analyzeBtn');
const resultsSection = document.getElementById('resultsSection');
const errorMessage = document.getElementById('errorMessage');
const progressBar = document.getElementById('progressBar');
const progressFill = document.getElementById('progressFill');

// Enter key to analyze
if (urlInput) {
    urlInput.addEventListener('keypress', (e) => {
        if (e.key === 'Enter') {
            analyzeUrl();
        }
    });
}

if (analyzeBtn) analyzeBtn.addEventListener('click', analyzeUrl);

async function analyzeUrl() {
    const url = (urlInput && urlInput.value) ? urlInput.value.trim() : '';
    
    if (!url) {
        showError('Please enter a URL to analyze');
        return;
    }

    // Reset UI
    if (errorMessage) errorMessage.style.display = 'none';
    if (resultsSection) resultsSection.style.display = 'none';
    if (analyzeBtn) { analyzeBtn.disabled = true; analyzeBtn.innerHTML = '<span class="loading"></span>Analyzing...'; }
    if (progressBar) progressBar.style.display = 'block';
    if (progressFill) progressFill.style.width = '0%';
    
    let progress = 0;
    let progressInterval = null;
    
    try {
        progressInterval = setInterval(() => {
            progress += Math.random() * 15;
            if (progress > 90) progress = 90;
            if (progressFill) progressFill.style.width = progress + '%';
        }, 200);

        const apiUrl = '/api/analyze';
        const response = await fetch(apiUrl, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'Accept': 'application/json' },
            body: JSON.stringify({ url: url }),
            mode: 'cors',
            credentials: 'same-origin'
        });

        if (progressInterval) { clearInterval(progressInterval); progressInterval = null; }
        if (progressFill) progressFill.style.width = '100%';

        if (!response.ok) {
            let errMsg = 'Analysis failed';
            try { const errData = await response.json(); errMsg = errData.error || errMsg; } catch (e) { errMsg = `Server error: ${response.status} ${response.statusText}`; }
            throw new Error(errMsg);
        }

        const data = await response.json();
        setTimeout(() => {
            if (progressBar) progressBar.style.display = 'none';
            displayResults(data);
        }, 300);
    } catch (error) {
        if (progressInterval) { clearInterval(progressInterval); progressInterval = null; }
        if (progressBar) progressBar.style.display = 'none';
        showError(error.message || 'Failed to analyze URL. Please try again.');
    } finally {
        if (analyzeBtn) { analyzeBtn.disabled = false; analyzeBtn.innerHTML = 'Analyze URL'; }
    }
}

function displayResults(data) {
    if (!data) { showError('Invalid response from server'); return; }

    const verdictText = document.getElementById('verdictText');
    const riskScore = document.getElementById('riskScore');

    if (verdictText) {
        verdictText.textContent = data.verdict || 'Analysis Complete';
        if (data.is_original === true) {
            verdictText.style.color = 'var(--accent-success)';
            verdictText.style.fontSize = '1.8rem';
            verdictText.style.fontWeight = '800';
        } else if (data.is_original === false && data.matched_brand) {
            verdictText.style.color = 'var(--accent-danger)';
            verdictText.style.fontSize = '1.8rem';
            verdictText.style.fontWeight = '900';
        } else if (data.overall_risk_score >= 70) {
            verdictText.style.color = 'var(--accent-danger)';
            verdictText.style.fontWeight = '700';
        } else if (data.overall_risk_score >= 40) {
            verdictText.style.color = 'var(--accent-warning)';
            verdictText.style.fontWeight = '600';
        } else {
            verdictText.style.color = 'var(--text-primary)';
        }
    }
    if (riskScore) riskScore.textContent = data.overall_risk_score || 0;

    const riskBadge = document.getElementById('riskBadge');
    const score = data.overall_risk_score || 0;
    if (riskBadge) {
        if (data.is_original === true) {
            riskBadge.textContent = '✅ ORIGINAL WEBSITE';
            riskBadge.className = 'risk-badge low';
            riskBadge.style.background = 'rgba(16, 185, 129, 0.3)';
            riskBadge.style.color = 'var(--accent-success)';
            riskBadge.style.fontSize = '1rem';
            riskBadge.style.padding = '0.8rem 1.5rem';
            riskBadge.style.border = '2px solid var(--accent-success)';
            if (riskScore) riskScore.className = 'risk-score risk-low';
        } else if (data.is_original === false && data.matched_brand) {
            riskBadge.textContent = '🚨 FAKE WEBSITE - IMPERSONATING ' + data.matched_brand.toUpperCase();
            riskBadge.className = 'risk-badge high';
            riskBadge.style.background = 'rgba(239, 68, 68, 0.3)';
            riskBadge.style.color = 'var(--accent-danger)';
            riskBadge.style.fontSize = '1rem';
            riskBadge.style.padding = '0.8rem 1.5rem';
            riskBadge.style.border = '2px solid var(--accent-danger)';
            riskBadge.style.fontWeight = '800';
            if (riskScore) riskScore.className = 'risk-score risk-high';
        } else if (score >= 70) {
            riskBadge.textContent = '🚨 HIGH RISK - LIKELY FAKE';
            riskBadge.className = 'risk-badge high';
            if (riskScore) riskScore.className = 'risk-score risk-high';
        } else if (score >= 40) {
            riskBadge.textContent = '⚠️ MODERATE RISK';
            riskBadge.className = 'risk-badge medium';
            if (riskScore) riskScore.className = 'risk-score risk-medium';
        } else {
            riskBadge.textContent = '✅ LOW RISK';
            riskBadge.className = 'risk-badge low';
            if (riskScore) riskScore.className = 'risk-score risk-low';
        }
    }

    if (data.matched_brand && data.official_domain) {
        const verdictCard = document.querySelector('.verdict-card');
        if (verdictCard) {
            const existingBrandInfo = document.getElementById('brandInfo');
            if (existingBrandInfo) existingBrandInfo.remove();

            const brandInfo = document.createElement('div');
            brandInfo.id = 'brandInfo';
            brandInfo.style.marginTop = '1.5rem';
            brandInfo.style.padding = '1.5rem';
            brandInfo.style.background = data.is_original ? 'rgba(16,185,129,0.1)' : 'rgba(239,68,68,0.1)';
            brandInfo.style.borderRadius = '12px';
            brandInfo.style.border = `2px solid ${data.is_original ? 'var(--accent-success)' : 'var(--accent-danger)'}`;

            if (data.is_original) {
                brandInfo.innerHTML = `\n                    <h3 style="color: var(--accent-success); margin-bottom: 0.5rem; font-size: 1.2rem; font-weight: 700;">✅ Verified Original Website</h3>\n                    <p style="color: var(--text-secondary); margin: 0.5rem 0; font-size: 1rem;">\n                        <strong>Brand:</strong> <span style="color: var(--accent-success); font-weight: 600;">${data.matched_brand}</span>\n                    </p>\n                    <p style="color: var(--text-secondary); margin: 0.5rem 0; font-size: 1rem;">\n                        <strong>Official Domain:</strong> <span style="color: var(--accent-success); font-weight: 600;">${data.official_domain}</span>\n                    </p>\n                `;
            } else {
                brandInfo.innerHTML = `\n                    <h3 style="color: var(--accent-danger); margin-bottom: 0.5rem; font-size: 1.2rem; font-weight: 800;">🚨 FAKE Website Detected</h3>\n                    <p style="color: var(--text-secondary); margin: 0.5rem 0; font-size: 1rem;">\n                        <strong>Impersonating:</strong> <span style="color: var(--accent-danger); font-weight: 600;">${data.matched_brand}</span>\n                    </p>\n                    <p style="color: var(--text-secondary); margin: 0.5rem 0; font-size: 1rem;">\n                        <strong>⚠️ Official Domain:</strong> <span style="color: var(--accent-success); font-weight: 700; font-size: 1.1rem;">${data.official_domain}</span>\n                    </p>\n                    <p style="color: var(--accent-warning); margin-top: 1rem; font-weight: 700; font-size: 1rem;">\n                        ⚠️ WARNING: Do not enter personal information on this site!\n                    </p>\n                `;
            }

            verdictCard.appendChild(brandInfo);
        }
    }

    displayAnalysisCard('domainAnalysis', data.domain_analysis, 'Domain');
    displayAnalysisCard('sslAnalysis', data.ssl_analysis, 'SSL');
    displayAnalysisCard('whoisAnalysis', data.whois_analysis, 'WHOIS');
    displayAnalysisCard('reputationAnalysis', data.reputation_analysis, 'Reputation');
    displayAnalysisCard('contentAnalysis', data.content_analysis, 'Content');

    const recDiv = document.getElementById('recommendations');
    if (recDiv) {
        if (data.recommendations && data.recommendations.length > 0) {
            recDiv.innerHTML = '<h3>💡 Recommendations</h3><ul>';
            data.recommendations.forEach(rec => { recDiv.innerHTML += `<li>${rec}</li>`; });
            recDiv.innerHTML += '</ul>';
        } else {
            recDiv.innerHTML = '';
        }
    }

    if (resultsSection) resultsSection.style.display = 'block';
}

function displayAnalysisCard(elementId, data, type) {
    const element = document.getElementById(elementId);
    if (!element) { console.error(`Element with id ${elementId} not found`); return; }
    if (!data || data.error) { element.innerHTML = `<p style="color: var(--text-muted);">${data?.error || 'No data available'}</p>`; return; }

    let html = '';
    const riskScore = data.risk_score || 0;
    let badgeClass = 'low';
    if (riskScore >= 40) badgeClass = 'high'; else if (riskScore >= 20) badgeClass = 'medium';
    html += `<div class="risk-badge ${badgeClass}">Risk Score: ${riskScore}</div>`;

    if (data.warnings && data.warnings.length > 0) {
        html += '<ul class="warnings-list">';
        data.warnings.forEach(warning => { html += `<li>⚠️ ${warning}</li>`; });
        html += '</ul>';
    }

    if (type === 'Domain' && data.suspicious_patterns && data.suspicious_patterns.length > 0) {
        html += '<div class="details-section"><details><summary>Suspicious Patterns</summary><div class="details-content">';
        data.suspicious_patterns.forEach(pattern => { html += `• ${pattern}<br>`; });
        html += '</div></details></div>';
    }

    if (type === 'SSL' && data.certificate_info) {
        html += '<div class="details-section"><details><summary>Certificate Details</summary><div class="details-content">';
        if (data.certificate_info.validation_level) html += `Validation Level: ${data.certificate_info.validation_level}<br>`;
        if (data.certificate_info.issuer_organization) html += `Issuer: ${data.certificate_info.issuer_organization}<br>`;
        if (data.certificate_info.organization_name) html += `Organization: ${data.certificate_info.organization_name}<br>`;
        html += '</div></details></div>';
    }

    if (type === 'WHOIS' && data.whois_data) {
        html += '<div class="details-section"><details><summary>Registration Details</summary><div class="details-content">';
        if (data.whois_data.age_days !== undefined) html += `Domain Age: ${data.whois_data.age_days} days<br>`;
        if (data.whois_data.registrar) html += `Registrar: ${data.whois_data.registrar}<br>`;
        html += '</div></details></div>';
    }

    if (type === 'Reputation' && data.reputation_results) {
        html += '<div class="details-section"><details><summary>Reputation Results</summary><div class="details-content">';
        Object.entries(data.reputation_results).forEach(([key, value]) => { html += `${key}: ${typeof value === 'object' ? JSON.stringify(value, null, 2) : value}<br>`; });
        html += '</div></details></div>';
    }

    element.innerHTML = html;
}

function showError(message) {
    if (errorMessage) { errorMessage.textContent = message || 'An unknown error occurred'; errorMessage.style.display = 'block'; } else { console.error('Error message element not found:', message); }
}
