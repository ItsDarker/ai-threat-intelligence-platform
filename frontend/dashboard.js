/**
 * Dashboard JavaScript
 * Frontend logic for threat intelligence system
 */

const API_BASE_URL = 'http://localhost:5000/api';

// Global state
let authToken = null;
let charts = {};

// Initialize on page load
document.addEventListener('DOMContentLoaded', function() {
    initializeNavigation();
    loadDashboardData();
    setupEventListeners();

    // Refresh dashboard every 30 seconds
    setInterval(loadDashboardData, 30000);
});

// Navigation
function initializeNavigation() {
    const navLinks = document.querySelectorAll('.nav-link[data-section]');

    navLinks.forEach(link => {
        link.addEventListener('click', function(e) {
            e.preventDefault();

            // Update active state
            navLinks.forEach(l => l.classList.remove('active'));
            this.classList.add('active');

            // Show corresponding section
            const sectionId = this.dataset.section + '-section';
            document.querySelectorAll('.content-section').forEach(section => {
                section.style.display = 'none';
            });
            document.getElementById(sectionId).style.display = 'block';

            // Load section-specific data
            loadSectionData(this.dataset.section);
        });
    });
}

// Setup event listeners
function setupEventListeners() {
    // URL Scan
    document.getElementById('scanUrlBtn').addEventListener('click', scanURL);
    document.getElementById('urlInput').addEventListener('keypress', function(e) {
        if (e.key === 'Enter') scanURL();
    });

    // Email Scan
    document.getElementById('scanEmailBtn').addEventListener('click', scanEmail);

    // IOC Search
    document.getElementById('searchIocBtn').addEventListener('click', searchIOC);
    document.getElementById('iocSearch').addEventListener('keypress', function(e) {
        if (e.key === 'Enter') searchIOC();
    });

    // Alert filter
    document.getElementById('alertSeverityFilter').addEventListener('change', loadAlerts);
}

// Load section-specific data
function loadSectionData(section) {
    switch(section) {
        case 'dashboard':
            loadDashboardData();
            break;
        case 'threats':
            loadRecentThreats();
            break;
        case 'graph':
            loadGraphData();
            break;
        case 'alerts':
            loadAlerts();
            break;
    }
}

// Dashboard Data
async function loadDashboardData() {
    try {
        const response = await fetch(`${API_BASE_URL}/threat/stats`);
        const data = await response.json();

        // Update stats
        document.getElementById('stat-iocs').textContent = data.total_iocs.toLocaleString();
        document.getElementById('stat-phishing').textContent = data.phishing_urls.toLocaleString();
        document.getElementById('stat-ips').textContent = data.malicious_ips.toLocaleString();
        document.getElementById('stat-scans').textContent = data.total_scans.toLocaleString();

        // Update charts
        updateSourceChart(data.by_source);
        updateTypeChart(data.by_threat_type);

        // Load recent scans
        loadRecentScans();

        // Load alert count
        loadAlertCount();

    } catch (error) {
        console.error('Error loading dashboard data:', error);
    }
}

// Update source chart
function updateSourceChart(data) {
    const ctx = document.getElementById('sourceChart').getContext('2d');

    if (charts.sourceChart) {
        charts.sourceChart.destroy();
    }

    charts.sourceChart = new Chart(ctx, {
        type: 'doughnut',
        data: {
            labels: data.map(d => d._id),
            datasets: [{
                data: data.map(d => d.count),
                backgroundColor: [
                    '#0d6efd', '#6c757d', '#198754', '#ffc107', '#dc3545'
                ]
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: true,
            plugins: {
                legend: {
                    position: 'bottom'
                }
            }
        }
    });
}

// Update type chart
function updateTypeChart(data) {
    const ctx = document.getElementById('typeChart').getContext('2d');

    if (charts.typeChart) {
        charts.typeChart.destroy();
    }

    charts.typeChart = new Chart(ctx, {
        type: 'bar',
        data: {
            labels: data.map(d => d._id),
            datasets: [{
                label: 'Count',
                data: data.map(d => d.count),
                backgroundColor: '#0d6efd'
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: true,
            plugins: {
                legend: {
                    display: false
                }
            },
            scales: {
                y: {
                    beginAtZero: true
                }
            }
        }
    });
}

// Load recent scans
async function loadRecentScans() {
    try {
        const response = await fetch(`${API_BASE_URL}/scans/history?limit=10`);
        const data = await response.json();

        const container = document.getElementById('recentScans');

        if (data.scans.length === 0) {
            container.innerHTML = '<p class="text-muted">No scans yet</p>';
            return;
        }

        let html = '<table class="table table-hover"><thead><tr>';
        html += '<th>Type</th><th>Target</th><th>Result</th><th>Risk Score</th><th>Time</th>';
        html += '</tr></thead><tbody>';

        data.scans.forEach(scan => {
            const target = scan.url || scan.sender || 'N/A';
            const result = scan.result.prediction || 'N/A';
            const riskScore = scan.result.risk_score || 0;
            const riskClass = getRiskClass(riskScore);
            const time = new Date(scan.timestamp).toLocaleString();

            html += `<tr>
                <td><span class="badge bg-secondary">${scan.type}</span></td>
                <td style="max-width: 300px; overflow: hidden; text-overflow: ellipsis;">${target}</td>
                <td><span class="badge ${result === 'phishing' ? 'bg-danger' : 'bg-success'}">${result}</span></td>
                <td><span class="risk-badge risk-${riskClass}">${riskScore.toFixed(1)}%</span></td>
                <td>${time}</td>
            </tr>`;
        });

        html += '</tbody></table>';
        container.innerHTML = html;

    } catch (error) {
        console.error('Error loading recent scans:', error);
    }
}

// Scan URL
async function scanURL() {
    const url = document.getElementById('urlInput').value;
    const includeWhois = document.getElementById('includeWhois').checked;

    if (!url) {
        showAlert('Please enter a URL', 'warning');
        return;
    }

    showLoading(true);

    try {
        const response = await fetch(`${API_BASE_URL}/scan/url`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({ url, include_whois: includeWhois })
        });

        const data = await response.json();
        displayScanResults(data, 'url');

    } catch (error) {
        console.error('Error scanning URL:', error);
        showAlert('Error scanning URL', 'danger');
    } finally {
        showLoading(false);
    }
}

// Scan Email
async function scanEmail() {
    const sender = document.getElementById('emailSender').value;
    const subject = document.getElementById('emailSubject').value;
    const emailBody = document.getElementById('emailBody').value;

    if (!emailBody) {
        showAlert('Please enter email content', 'warning');
        return;
    }

    showLoading(true);

    try {
        const response = await fetch(`${API_BASE_URL}/scan/email`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({
                email_body: emailBody,
                sender: sender,
                subject: subject
            })
        });

        const data = await response.json();
        displayScanResults(data, 'email');

    } catch (error) {
        console.error('Error scanning email:', error);
        showAlert('Error scanning email', 'danger');
    } finally {
        showLoading(false);
    }
}

// Display scan results
function displayScanResults(data, type) {
    const resultsCard = document.getElementById('scanResults');
    const resultsContent = document.getElementById('scanResultsContent');

    const prediction = data.prediction || 'unknown';
    const riskScore = data.risk_score || 0;
    const riskClass = getRiskClass(riskScore);
    const confidence = data.confidence || 0;

    let html = `
        <div class="scan-result ${prediction === 'phishing' ? 'phishing' : 'safe'} fade-in">
            <div class="row">
                <div class="col-md-3">
                    <div class="risk-score-container">
                        <div class="risk-score ${riskClass}">${riskScore.toFixed(1)}</div>
                        <div class="text-muted">Risk Score</div>
                    </div>
                </div>
                <div class="col-md-9">
                    <h4>
                        ${prediction === 'phishing' ?
                          '<i class="fas fa-exclamation-triangle text-danger"></i> PHISHING DETECTED' :
                          '<i class="fas fa-check-circle text-success"></i> APPEARS SAFE'}
                    </h4>
                    <p class="mb-2">
                        <strong>Prediction:</strong>
                        <span class="badge ${prediction === 'phishing' ? 'bg-danger' : 'bg-success'}">
                            ${prediction.toUpperCase()}
                        </span>
                    </p>
                    <p class="mb-2">
                        <strong>Confidence:</strong> ${(confidence * 100).toFixed(1)}%
                    </p>
                    <p class="mb-2">
                        <strong>Risk Level:</strong>
                        <span class="risk-badge risk-${riskClass}">${data.risk_level || riskClass}</span>
                    </p>
                </div>
            </div>
    `;

    // Add risk factors if available
    if (data.risk_factors && data.risk_factors.length > 0) {
        html += `
            <hr>
            <h5>Risk Factors:</h5>
            <ul>
                ${data.risk_factors.map(factor => `<li>${factor}</li>`).join('')}
            </ul>
        `;
    }

    // Add features if available
    if (data.features && Object.keys(data.features).length > 0) {
        html += `
            <hr>
            <h5>Extracted Features:</h5>
            <div class="features-list">
                ${Object.entries(data.features).slice(0, 20).map(([key, value]) => `
                    <div class="feature-item">
                        <strong>${key}:</strong> ${value}
                    </div>
                `).join('')}
            </div>
        `;
    }

    html += '</div>';

    resultsContent.innerHTML = html;
    resultsCard.style.display = 'block';
    resultsCard.scrollIntoView({ behavior: 'smooth' });
}

// Search IOC
async function searchIOC() {
    const ioc = document.getElementById('iocSearch').value;
    const type = document.getElementById('iocType').value;

    if (!ioc) {
        showAlert('Please enter an IOC to search', 'warning');
        return;
    }

    showLoading(true);

    try {
        const response = await fetch(`${API_BASE_URL}/threat/search?ioc=${encodeURIComponent(ioc)}&type=${type}`);
        const data = await response.json();

        displayIOCResults(data);

    } catch (error) {
        console.error('Error searching IOC:', error);
        showAlert('Error searching IOC', 'danger');
    } finally {
        showLoading(false);
    }
}

// Display IOC results
function displayIOCResults(data) {
    const resultsCard = document.getElementById('iocResults');
    const resultsContent = document.getElementById('iocResultsContent');

    if (data.count === 0) {
        resultsContent.innerHTML = `
            <div class="alert alert-info">
                <i class="fas fa-info-circle"></i> No results found for "${data.ioc}"
            </div>
        `;
    } else {
        let html = `<h5>Found ${data.count} result(s) for: ${data.ioc}</h5><hr>`;

        data.results.forEach(result => {
            html += `
                <div class="card mb-3">
                    <div class="card-body">
                        <h6>
                            <span class="badge bg-primary">${result.type}</span>
                            ${result.value}
                        </h6>
                        <p class="mb-1"><strong>Source:</strong> ${result.source}</p>
                        <p class="mb-1"><strong>Threat Type:</strong> ${result.threat_type}</p>
                        <p class="mb-1"><strong>Confidence:</strong> ${result.confidence}</p>
                        <p class="mb-1"><strong>Collected:</strong> ${new Date(result.collected_at).toLocaleString()}</p>
                    </div>
                </div>
            `;
        });

        resultsContent.innerHTML = html;
    }

    resultsCard.style.display = 'block';
}

// Load recent threats
async function loadRecentThreats() {
    try {
        const response = await fetch(`${API_BASE_URL}/threat/recent?hours=24&limit=50`);
        const data = await response.json();

        const container = document.getElementById('recentThreats');

        if (data.count === 0) {
            container.innerHTML = '<p class="text-muted">No recent threats</p>';
            return;
        }

        let html = '<table class="table table-hover"><thead><tr>';
        html += '<th>Type</th><th>Value</th><th>Source</th><th>Threat Type</th><th>Collected</th>';
        html += '</tr></thead><tbody>';

        data.threats.forEach(threat => {
            const time = new Date(threat.collected_at).toLocaleString();

            html += `<tr>
                <td><span class="badge bg-info">${threat.type}</span></td>
                <td style="max-width: 300px; overflow: hidden; text-overflow: ellipsis;">${threat.value}</td>
                <td>${threat.source}</td>
                <td>${threat.threat_type}</td>
                <td>${time}</td>
            </tr>`;
        });

        html += '</tbody></table>';
        container.innerHTML = html;

    } catch (error) {
        console.error('Error loading recent threats:', error);
    }
}

// Load graph data
async function loadGraphData() {
    try {
        const response = await fetch(`${API_BASE_URL}/correlation/graph?limit=100`);
        const data = await response.json();

        renderGraph(data);

    } catch (error) {
        console.error('Error loading graph data:', error);
    }
}

// Render graph visualization
function renderGraph(data) {
    const container = document.getElementById('graphVisualization');
    container.innerHTML = ''; // Clear previous

    if (data.nodes.length === 0) {
        container.innerHTML = '<div class="alert alert-info">No graph data available. Import IOCs into Neo4j first.</div>';
        return;
    }

    const width = container.clientWidth;
    const height = 600;

    const svg = d3.select('#graphVisualization')
        .append('svg')
        .attr('width', width)
        .attr('height', height);

    // Create simulation
    const simulation = d3.forceSimulation(data.nodes)
        .force('link', d3.forceLink(data.edges).id(d => d.id).distance(100))
        .force('charge', d3.forceManyBody().strength(-300))
        .force('center', d3.forceCenter(width / 2, height / 2));

    // Create links
    const link = svg.append('g')
        .selectAll('line')
        .data(data.edges)
        .enter().append('line')
        .attr('class', 'link')
        .attr('stroke-width', 2);

    // Create nodes
    const node = svg.append('g')
        .selectAll('g')
        .data(data.nodes)
        .enter().append('g')
        .attr('class', 'node')
        .call(d3.drag()
            .on('start', dragstarted)
            .on('drag', dragged)
            .on('end', dragended));

    node.append('circle')
        .attr('r', 10)
        .attr('fill', d => getNodeColor(d.label));

    node.append('text')
        .attr('dx', 12)
        .attr('dy', 4)
        .text(d => d.value);

    // Update positions
    simulation.on('tick', () => {
        link
            .attr('x1', d => d.source.x)
            .attr('y1', d => d.source.y)
            .attr('x2', d => d.target.x)
            .attr('y2', d => d.target.y);

        node
            .attr('transform', d => `translate(${d.x},${d.y})`);
    });

    // Drag functions
    function dragstarted(event, d) {
        if (!event.active) simulation.alphaTarget(0.3).restart();
        d.fx = d.x;
        d.fy = d.y;
    }

    function dragged(event, d) {
        d.fx = event.x;
        d.fy = event.y;
    }

    function dragended(event, d) {
        if (!event.active) simulation.alphaTarget(0);
        d.fx = null;
        d.fy = null;
    }
}

// Get node color based on type
function getNodeColor(label) {
    const colors = {
        'IP': '#dc3545',
        'DOMAIN': '#0d6efd',
        'URL': '#ffc107',
        'HASH': '#198754'
    };
    return colors[label] || '#6c757d';
}

// Load alerts
async function loadAlerts() {
    const severity = document.getElementById('alertSeverityFilter').value;

    try {
        let url = `${API_BASE_URL}/alerts?hours=24`;
        if (severity) url += `&severity=${severity}`;

        const response = await fetch(url);
        const data = await response.json();

        const container = document.getElementById('alertsList');

        if (data.count === 0) {
            container.innerHTML = '<p class="text-muted">No alerts</p>';
            return;
        }

        let html = '';
        data.alerts.forEach(alert => {
            const time = new Date(alert.timestamp).toLocaleString();

            html += `
                <div class="alert-item ${alert.severity}">
                    <h6>
                        <i class="fas fa-exclamation-circle"></i> ${alert.title}
                        <span class="badge bg-dark float-end">${alert.severity.toUpperCase()}</span>
                    </h6>
                    <p>${alert.description}</p>
                    <div class="alert-timestamp">${time}</div>
                </div>
            `;
        });

        container.innerHTML = html;

    } catch (error) {
        console.error('Error loading alerts:', error);
    }
}

// Load alert count
async function loadAlertCount() {
    try {
        const response = await fetch(`${API_BASE_URL}/alerts?hours=24`);
        const data = await response.json();

        document.getElementById('alertCount').textContent = data.count;

    } catch (error) {
        console.error('Error loading alert count:', error);
    }
}

// Helper functions
function getRiskClass(score) {
    if (score >= 80) return 'critical';
    if (score >= 60) return 'high';
    if (score >= 40) return 'medium';
    if (score >= 20) return 'low';
    return 'minimal';
}

function showLoading(show) {
    document.getElementById('loadingSpinner').style.display = show ? 'flex' : 'none';
}

function showAlert(message, type) {
    // Simple alert for now - could be enhanced with a toast system
    alert(message);
}
