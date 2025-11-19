#!/bin/bash
set -euo pipefail

print_info() { echo "[INFO] $*"; }
print_error() { echo "[ERROR] $*" >&2; }

print_info "Generating Comprehensive Security Dashboard with embedded findings..."

# Create temporary files for HTML content
SEMGREP_HTML_FILE=$(mktemp)
TRIVY_HTML_FILE=$(mktemp)
GITLEAKS_HTML_FILE=$(mktemp)

# Function to escape HTML characters
escape_html() {
    echo "$1" | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g; s/"/\&quot;/g; s/'"'"'/\&#39;/g'
}

# Function to truncate long text
truncate_text() {
    local text="$1"
    local max_length="${2:-100}"
    if [ ${#text} -gt $max_length ]; then
        echo "${text:0:$max_length}..."
    else
        echo "$text"
    fi
}

# Initialize variables
SEMGrep_COUNT=0
SEMGrep_ERROR=0
SEMGrep_WARNING=0
TRIVY_COUNT=0
TRIVY_CRITICAL=0
TRIVY_HIGH=0
GITLEAKS_COUNT=0

# Process Semgrep findings
if [ -f "gl-semgrep-sast-report.json" ]; then
    print_info "Processing Semgrep findings..."
    SEMGrep_COUNT=$(jq '.results | length' gl-semgrep-sast-report.json 2>/dev/null || echo "0")
    SEMGrep_ERROR=$(jq '[.results[] | select(.extra.severity == "ERROR")] | length' gl-semgrep-sast-report.json 2>/dev/null || echo "0")
    SEMGrep_WARNING=$(jq '[.results[] | select(.extra.severity == "WARNING")] | length' gl-semgrep-sast-report.json 2>/dev/null || echo "0")
    
    # Generate HTML for Semgrep findings
    if [ $SEMGrep_COUNT -gt 0 ]; then
        {
            echo "<div class='findings-section'><h4>🔍 Detailed Code Findings</h4>"
            jq -c '.results[]' gl-semgrep-sast-report.json 2>/dev/null | while read -r finding; do
                check_id=$(echo "$finding" | jq -r '.check_id // "N/A"' 2>/dev/null || echo "N/A")
                path=$(echo "$finding" | jq -r '.path // "N/A"' 2>/dev/null || echo "N/A")
                line=$(echo "$finding" | jq -r '.start.line // "N/A"' 2>/dev/null || echo "N/A")
                message=$(echo "$finding" | jq -r '.extra.message // "N/A"' 2>/dev/null || echo "N/A")
                severity=$(echo "$finding" | jq -r '.extra.severity // "INFO"' 2>/dev/null || echo "INFO")
                fix=$(echo "$finding" | jq -r '.extra.fix // "No fix provided"' 2>/dev/null || echo "No fix provided")
                
                # Escape HTML
                message=$(escape_html "$message")
                fix=$(escape_html "$fix")
                message_short=$(truncate_text "$message" 120)
                fix_short=$(truncate_text "$fix" 80)
                
                severity_class="badge-info"
                case "$severity" in
                    "ERROR") severity_class="badge-error" ;;
                    "WARNING") severity_class="badge-warning" ;;
                esac
                
                echo "<div class='finding-detail'>
                    <div class='finding-header'>
                        <span class='severity-badge $severity_class'>$severity</span>
                        <strong>$check_id</strong> - $path:$line
                    </div>
                    <div class='finding-message'>$message_short</div>
                    <details class='finding-details'>
                        <summary>View Details</summary>
                        <div class='finding-full-message'><strong>Message:</strong> $message</div>
                        <div class='finding-fix'><strong>Suggested Fix:</strong> <code>$fix</code></div>
                    </details>
                </div>"
            done
            echo "</div>"
        } > "$SEMGREP_HTML_FILE"
    else
        echo "<div class='no-findings'><span class='badge badge-info'>Clean</span> No code security issues detected</div>" > "$SEMGREP_HTML_FILE"
    fi
else
    echo "<div class='no-findings'><span class='badge badge-warning'>Not Available</span> Semgrep report not found</div>" > "$SEMGREP_HTML_FILE"
fi

# Process Trivy findings
if [ -f "trivy-deps-report.json" ]; then
    print_info "Processing Trivy findings..."
    TRIVY_COUNT=$(jq '[.Results[].Vulnerabilities? // []] | flatten | length' trivy-deps-report.json 2>/dev/null || echo "0")
    TRIVY_CRITICAL=$(jq '[.Results[].Vulnerabilities? // [] | .[] | select(.Severity == "CRITICAL")] | length' trivy-deps-report.json 2>/dev/null || echo "0")
    TRIVY_HIGH=$(jq '[.Results[].Vulnerabilities? // [] | .[] | select(.Severity == "HIGH")] | length' trivy-deps-report.json 2>/dev/null || echo "0")
    
    # Generate HTML for Trivy findings
    if [ $TRIVY_COUNT -gt 0 ]; then
        {
            echo "<div class='findings-section'><h4>📦 Dependency Vulnerabilities</h4>"
            # Process each target
            jq -c '.Results[]' trivy-deps-report.json 2>/dev/null | while read -r result; do
                target=$(echo "$result" | jq -r '.Target // "Unknown"' 2>/dev/null || echo "Unknown")
                vulnerabilities=$(echo "$result" | jq -c '.Vulnerabilities // []' 2>/dev/null || echo "[]")
                
                # Process vulnerabilities for this target
                echo "$vulnerabilities" | jq -c '.[]' 2>/dev/null | while read -r vuln; do
                    vuln_id=$(echo "$vuln" | jq -r '.VulnerabilityID // "N/A"' 2>/dev/null || echo "N/A")
                    pkg_name=$(echo "$vuln" | jq -r '.PkgName // "N/A"' 2>/dev/null || echo "N/A")
                    installed_version=$(echo "$vuln" | jq -r '.InstalledVersion // "N/A"' 2>/dev/null || echo "N/A")
                    fixed_version=$(echo "$vuln" | jq -r '.FixedVersion // "Not fixed"' 2>/dev/null || echo "Not fixed")
                    severity=$(echo "$vuln" | jq -r '.Severity // "UNKNOWN"' 2>/dev/null || echo "UNKNOWN")
                    description=$(echo "$vuln" | jq -r '.Description // "No description"' 2>/dev/null || echo "No description")
                    
                    # Escape HTML
                    description=$(escape_html "$description")
                    description_short=$(truncate_text "$description" 100)
                    
                    severity_class="badge-info"
                    case "$severity" in
                        "CRITICAL") severity_class="badge-critical" ;;
                        "HIGH") severity_class="badge-high" ;;
                        "MEDIUM") severity_class="badge-warning" ;;
                        "LOW") severity_class="badge-low" ;;
                    esac
                    
                    echo "<div class='finding-detail'>
                        <div class='finding-header'>
                            <span class='severity-badge $severity_class'>$severity</span>
                            <strong>$vuln_id</strong> - $pkg_name ($installed_version)
                        </div>
                        <div class='finding-message'>Target: $target</div>
                        <div class='finding-message'>$description_short</div>
                        <details class='finding-details'>
                            <summary>View Details</summary>
                            <div class='finding-full-message'><strong>Description:</strong> $description</div>
                            <div class='finding-fix'><strong>Fixed Version:</strong> $fixed_version</div>
                        </details>
                    </div>"
                done
            done
            echo "</div>"
        } > "$TRIVY_HTML_FILE"
    else
        echo "<div class='no-findings'><span class='badge badge-info'>Clean</span> No dependency vulnerabilities found</div>" > "$TRIVY_HTML_FILE"
    fi
else
    echo "<div class='no-findings'><span class='badge badge-warning'>Not Available</span> Trivy report not found</div>" > "$TRIVY_HTML_FILE"
fi

# Process Gitleaks findings
if [ -f "leaks-report.json" ]; then
    print_info "Processing Gitleaks findings..."
    GITLEAKS_COUNT=$(jq '. | length' leaks-report.json 2>/dev/null || echo "0")
    
    # Generate HTML for Gitleaks findings
    if [ $GITLEAKS_COUNT -gt 0 ]; then
        {
            echo "<div class='findings-section'><h4>🔑 Potential Secrets Found</h4>"
            jq -c '.[]' leaks-report.json 2>/dev/null | while read -r leak; do
                description=$(echo "$leak" | jq -r '.Description // "N/A"' 2>/dev/null || echo "N/A")
                file=$(echo "$leak" | jq -r '.File // "N/A"' 2>/dev/null || echo "N/A")
                line=$(echo "$leak" | jq -r '.Line // "N/A"' 2>/dev/null || echo "N/A")
                secret=$(echo "$leak" | jq -r '.Secret // "N/A"' 2>/dev/null || echo "N/A")
                
                # Escape and truncate
                description=$(escape_html "$description")
                secret_short=$(echo "$secret" | head -c 20)
                if [ ${#secret} -gt 20 ]; then
                    secret_short="${secret_short}..."
                fi
                
                echo "<div class='finding-detail'>
                    <div class='finding-header'>
                        <span class='severity-badge badge-critical'>SECRET</span>
                        <strong>$description</strong> - $file:$line
                    </div>
                    <div class='finding-message'>Secret: <code>$secret_short</code></div>
                    <details class='finding-details'>
                        <summary>View Full Secret</summary>
                        <div class='finding-full-message'><strong>Full Secret:</strong> <code style='word-break: break-all;'>$secret</code></div>
                    </details>
                </div>"
            done
            echo "</div>"
        } > "$GITLEAKS_HTML_FILE"
    else
        echo "<div class='no-findings'><span class='badge badge-info'>Clean</span> No secrets detected</div>" > "$GITLEAKS_HTML_FILE"
    fi
else
    echo "<div class='no-findings'><span class='badge badge-warning'>Not Available</span> Gitleaks report not found</div>" > "$GITLEAKS_HTML_FILE"
fi

# Process ZAP report
if [ -f "zap-security-report.html" ]; then
    ZAP_STATUS="Available"
    ZAP_REPORT_HTML="<div class='findings-section'><h4>🌐 Web Application Security Scan</h4>
    <div class='zap-report'>
        <p><strong>ZAP Dynamic Application Security Testing completed</strong></p>
        <p>Scan target: https://scschat.tnt.sarawak.gov.my/apps</p>
        <div class='alert alert-info'>
            <strong>Note:</strong> Full ZAP HTML report with detailed vulnerability information is available.
        </div>
    </div></div>"
else
    ZAP_STATUS="Not Available"
    ZAP_REPORT_HTML="<div class='no-findings'><span class='badge badge-warning'>Not Available</span> ZAP report not found</div>"
fi

# Calculate totals
TOTAL_FINDINGS=$((SEMGrep_COUNT + TRIVY_COUNT + GITLEAKS_COUNT))
TOTAL_CRITICAL=$((TRIVY_CRITICAL + SEMGrep_ERROR))
TOTAL_HIGH=$((TRIVY_HIGH + SEMGrep_WARNING))

print_info "=== Finding Counts ==="
print_info "Semgrep: $SEMGrep_COUNT (Error: $SEMGrep_ERROR, Warning: $SEMGrep_WARNING)"
print_info "Trivy: $TRIVY_COUNT (Critical: $TRIVY_CRITICAL, High: $TRIVY_HIGH)"
print_info "Gitleaks: $GITLEAKS_COUNT"
print_info "Total: $TOTAL_FINDINGS"

# Read the HTML content from temporary files
SEMGREP_FINDINGS_HTML=$(cat "$SEMGREP_HTML_FILE")
TRIVY_FINDINGS_HTML=$(cat "$TRIVY_HTML_FILE")
GITLEAKS_FINDINGS_HTML=$(cat "$GITLEAKS_HTML_FILE")

# Clean up temporary files
rm -f "$SEMGREP_HTML_FILE" "$TRIVY_HTML_FILE" "$GITLEAKS_HTML_FILE"

# Generate the comprehensive HTML dashboard
cat <<EOF > security-dashboard.html
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Comprehensive Security Dashboard</title>
    <style>
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body { font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background: #f5f7fa; color: #333; line-height: 1.6; }
        .container { max-width: 1400px; margin: 0 auto; padding: 20px; }
        .header { background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 2rem; border-radius: 10px; margin-bottom: 2rem; box-shadow: 0 4px 6px rgba(0,0,0,0.1); }
        .header h1 { margin-bottom: 0.5rem; font-size: 2.5rem; }
        .header p { opacity: 0.9; font-size: 1.1rem; }
        
        .summary-cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 1rem; margin-bottom: 2rem; }
        .card { background: white; padding: 1.5rem; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); text-align: center; }
        .card.critical { border-left: 4px solid #dc3545; }
        .card.high { border-left: 4px solid #fd7e14; }
        .card.medium { border-left: 4px solid #ffc107; }
        .card.low { border-left: 4px solid #20c997; }
        .card.total { border-left: 4px solid #6f42c1; }
        .card-number { font-size: 2rem; font-weight: bold; margin-bottom: 0.5rem; }
        .card-label { color: #666; font-size: 0.9rem; }
        
        .detailed-findings { display: grid; grid-template-columns: 1fr; gap: 2rem; margin-bottom: 2rem; }
        .tool-section { background: white; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); overflow: hidden; }
        .tool-header { background: #343a40; color: white; padding: 1rem; font-weight: bold; font-size: 1.2rem; }
        .tool-content { padding: 1.5rem; max-height: 600px; overflow-y: auto; }
        
        .findings-section h4 { margin-bottom: 1rem; color: #495057; border-bottom: 2px solid #e9ecef; padding-bottom: 0.5rem; }
        .finding-detail { border: 1px solid #e9ecef; border-radius: 5px; padding: 1rem; margin-bottom: 1rem; background: #f8f9fa; }
        .finding-header { display: flex; align-items: center; gap: 0.5rem; margin-bottom: 0.5rem; flex-wrap: wrap; }
        .finding-message { color: #495057; margin-bottom: 0.5rem; }
        .finding-details { margin-top: 0.5rem; }
        .finding-details summary { cursor: pointer; color: #007bff; font-weight: bold; }
        .finding-details div { margin-top: 0.5rem; padding: 0.5rem; background: white; border-radius: 3px; }
        .finding-full-message { white-space: pre-wrap; }
        .finding-fix code { background: #272822; color: #f8f8f2; padding: 0.5rem; border-radius: 3px; display: block; white-space: pre-wrap; font-family: 'Courier New', monospace; }
        
        .no-findings { text-align: center; padding: 2rem; color: #6c757d; }
        
        .severity-badge { display: inline-block; padding: 0.25rem 0.5rem; border-radius: 3px; font-size: 0.8rem; font-weight: bold; }
        .badge-critical { background: #dc3545; color: white; }
        .badge-high { background: #fd7e14; color: white; }
        .badge-warning { background: #ffc107; color: black; }
        .badge-low { background: #20c997; color: white; }
        .badge-info { background: #17a2b8; color: white; }
        .badge-error { background: #dc3545; color: white; }
        
        .timestamp { text-align: center; margin-top: 2rem; color: #666; font-size: 0.9rem; padding: 1rem; border-top: 1px solid #dee2e6; }
        
        .alert { padding: 1rem; border-radius: 5px; margin: 1rem 0; }
        .alert-info { background: #d1ecf1; border: 1px solid #bee5eb; color: #0c5460; }
        
        code { background: #f8f9fa; padding: 0.2rem 0.4rem; border-radius: 3px; font-family: 'Courier New', monospace; }
        
        @media (max-width: 768px) {
            .container { padding: 10px; }
            .header { padding: 1rem; }
            .header h1 { font-size: 2rem; }
            .summary-cards { grid-template-columns: repeat(2, 1fr); }
            .finding-header { flex-direction: column; align-items: flex-start; }
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🔒 Comprehensive Security Dashboard</h1>
            <p>All security findings embedded in one report - $(basename $(pwd))</p>
            <p>Branch: ${CI_COMMIT_REF_NAME:-unknown} | Generated: $(date)</p>
        </div>
        
        <div class="summary-cards">
            <div class="card total">
                <div class="card-number">$TOTAL_FINDINGS</div>
                <div class="card-label">Total Findings</div>
            </div>
            <div class="card critical">
                <div class="card-number">$TOTAL_CRITICAL</div>
                <div class="card-label">Critical Issues</div>
            </div>
            <div class="card high">
                <div class="card-number">$TOTAL_HIGH</div>
                <div class="card-label">High Severity</div>
            </div>
            <div class="card medium">
                <div class="card-number">$GITLEAKS_COUNT</div>
                <div class="card-label">Secrets Found</div>
            </div>
            <div class="card low">
                <div class="card-number">4</div>
                <div class="card-label">Security Tools</div>
            </div>
        </div>
        
        <div class="detailed-findings">
            <!-- Semgrep Findings -->
            <div class="tool-section">
                <div class="tool-header">🔍 Semgrep SAST - Code Security Analysis ($SEMGrep_COUNT findings)</div>
                <div class="tool-content">
                    $SEMGREP_FINDINGS_HTML
                </div>
            </div>
            
            <!-- Trivy Findings -->
            <div class="tool-section">
                <div class="tool-header">📦 Trivy - Dependency Vulnerabilities ($TRIVY_COUNT vulnerabilities)</div>
                <div class="tool-content">
                    $TRIVY_FINDINGS_HTML
                </div>
            </div>
            
            <!-- Gitleaks Findings -->
            <div class="tool-section">
                <div class="tool-header">🔑 Gitleaks - Secrets Detection ($GITLEAKS_COUNT secrets)</div>
                <div class="tool-content">
                    $GITLEAKS_FINDINGS_HTML
                </div>
            </div>
            
            <!-- ZAP Findings -->
            <div class="tool-section">
                <div class="tool-header">🌐 OWASP ZAP - Web Application Security</div>
                <div class="tool-content">
                    $ZAP_REPORT_HTML
                </div>
            </div>
        </div>
        
        <div class="timestamp">
            Comprehensive Security Report generated on: $(date) | 
            Pipeline: ${CI_PIPELINE_ID:-unknown} | 
            All findings embedded - No external files required
        </div>
    </div>
</body>
</html>
EOF

print_info "Comprehensive security dashboard generated: security-dashboard.html"
print_info "All findings are now embedded directly in the HTML - no need to download separate files!"

# Create a simple JSON summary for reference
cat <<EOF > security-summary.json
{
  "timestamp": "$(date -Iseconds)",
  "project": "$(basename $(pwd))",
  "summary": {
    "total_findings": $TOTAL_FINDINGS,
    "semgrep": $SEMGrep_COUNT,
    "trivy": $TRIVY_COUNT,
    "gitleaks": $GITLEAKS_COUNT,
    "embedded_report": "security-dashboard.html"
  }
}
EOF

print_info "Security summary generated: security-summary.json"