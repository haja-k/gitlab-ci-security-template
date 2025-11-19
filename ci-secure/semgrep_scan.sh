#!/bin/sh
set -euo pipefail

# Variables
RAW_JSON="semgrep-raw.json"
SAST_JSON="gl-semgrep-sast-report.json"
REPORT_MD="semgrep-report.md"
REPORT_HTML="semgrep-report.html"
LOG_FILE="semgrep.log"

print_info() { echo "[INFO] $*"; }
print_error() { echo "[ERROR] $*" >&2; }

print_info "Working directory: $(pwd)"

# Clean up old reports/logs
rm -f "$RAW_JSON" "$SAST_JSON" "$REPORT_MD" "$REPORT_HTML" "$LOG_FILE"

# Create symlink from /src to project dir if /src doesn't have code
if [ ! -d "/src/$CI_PROJECT_NAME" ]; then
  mkdir -p /src
  ln -s "$(pwd)" "/src/$CI_PROJECT_NAME"
  print_info "Created symlink /src/$CI_PROJECT_NAME -> $(pwd)"
fi

# Run Semgrep with rule packs directly
print_info "Running Semgrep..."
SEMGREP_SKIP_DOCKER_CHECK=1 semgrep \
  --config=p/security-audit \
  --config=p/owasp-top-ten \
  --config=p/cwe-top-25 \
  --config=p/javascript \
  --config=p/python \
  --exclude="**/test/**" \
  --exclude="**/tests/**" \
  --exclude="**/*test*" \
  --exclude="**/*spec*" \
  --exclude="**/*.test.*" \
  --exclude="**/*.spec.*" \
  --exclude="**/node_modules/**" \
  --exclude="**/vendor/**" \
  --exclude="**/third_party/**" \
  --exclude="**/bower_components/**" \
  --exclude="**/dist/**" \
  --exclude="**/build/**" \
  --exclude="**/public/**" \
  --exclude="**/assets/**" \
  --exclude="**/*.min.js" \
  --exclude="**/*.min.css" \
  --exclude="**/*.md" \
  --exclude="**/docs/**" \
  --exclude="**/*.json" \
  --exclude="**/*.yml" \
  --exclude="**/*.yaml" \
  --exclude="**/*.xml" \
  --exclude="**/package-lock.json" \
  --exclude="**/composer.lock" \
  --exclude="**/yarn.lock" \
  --exclude="**/Pipfile.lock" \
  --project-root="$(pwd)" \
  --json \
  --output="$RAW_JSON" \
  . 2>&1 | tee "$LOG_FILE" || true

# If no output, error
if [ ! -s "$RAW_JSON" ]; then
  print_error "Semgrep produced no output or failed. See $LOG_FILE"
  exit 1
fi

# Copy raw JSON to SAST JSON
cp "$RAW_JSON" "$SAST_JSON"

# Generate Markdown table summary
{
    echo "# Semgrep Security Scan Report"
    echo ""
    echo "| Severity | Description | File Affected |"
    echo "|----------|-------------|---------------|"
    
    # Check if there are any results
    RESULTS_COUNT=$(jq '.results | length' "$RAW_JSON" 2>/dev/null || echo "0")
    
    if [ "$RESULTS_COUNT" -gt 0 ]; then
        jq -r '.results[] | "| **\(.extra.severity | ascii_upcase)** | \(.extra.message | gsub("\\|"; "\\|")) | `\(.path):\(.start.line)` |"' "$RAW_JSON" 2>/dev/null
    else
        echo "| INFO | No security issues detected | N/A |"
    fi
    
    echo ""
    echo "---"
    echo ""
    echo "**Scan completed on:** $(date)"
    echo "**Total findings:** $RESULTS_COUNT"
    
} > "$REPORT_MD"

# Generate HTML Report
print_info "Generating HTML report..."

# Start HTML
cat <<EOF > "$REPORT_HTML"
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>Semgrep Security Scan Report</title>
  <style>
    body { font-family: Arial, sans-serif; background: #f8f9fa; margin: 20px; color: #333; }
    h1, h2 { text-align: center; }
    nav { text-align: center; margin-bottom: 20px; }
    nav a { margin: 0 10px; text-decoration: none; padding: 6px 12px; border-radius: 5px; font-weight: bold; }
    nav a.error { background: #dc3545; color: white; }
    nav a.warning { background: #fd7e14; color: white; }
    nav a.info { background: #17a2b8; color: white; }
    table { width: 100%; border-collapse: collapse; margin-bottom: 40px; }
    th, td { border: 1px solid #ddd; padding: 8px; vertical-align: top; }
    th { background: #343a40; color: white; }
    tr:nth-child(even) { background: #f2f2f2; }
    details { margin-top: 5px; }
    summary { cursor: pointer; font-weight: bold; color: #007bff; }
    pre { background: #272822; color: #f8f8f2; padding: 10px; border-radius: 5px; overflow-x: auto; }
    .severity-error { border-left: 4px solid #dc3545; }
    .severity-warning { border-left: 4px solid #fd7e14; }
    .severity-info { border-left: 4px solid #17a2b8; }
    .metadata { background: #e9ecef; padding: 10px; border-radius: 5px; margin: 5px 0; }
    .metadata-item { margin: 2px 0; }
  </style>
</head>
<body>

<h1>Semgrep Security Scan Report</h1>

<nav>
  <a href="#error" class="error">Error</a>
  <a href="#warning" class="warning">Warning</a>
  <a href="#info" class="info">Info</a>
</nav>
EOF

# Function to safely extract array or string fields
safe_extract() {
  local field=$1
  jq -r "if .${field}? then if type == \"array\" then .${field} | join(\", \") else .${field} end else \"N/A\" end" 2>/dev/null || echo "N/A"
}

# Function to render a section
render_section() {
  local severity=$1
  local label=$2
  local color_class=$3

  echo "<h2 id=\"$severity\">${label} Issues</h2>" >> "$REPORT_HTML"

  # Count issues by severity
  count=$(jq -r "[.results[] | select(.extra.severity == \"$severity\")] | length" "$RAW_JSON")
  
  if [ "$count" -eq 0 ]; then
    echo "<p>No ${label} issues found 🎉</p>" >> "$REPORT_HTML"
    return
  fi

  cat <<EOF >> "$REPORT_HTML"
  <table>
    <tr>
      <th>Rule ID</th>
      <th>File</th>
      <th>Line</th>
      <th>Description</th>
    </tr>
EOF

  # Process each finding of this severity
  jq -c ".results[] | select(.extra.severity == \"$severity\")" "$RAW_JSON" | while read -r finding; do
    check_id=$(echo "$finding" | jq -r '.check_id')
    path=$(echo "$finding" | jq -r '.path')
    line=$(echo "$finding" | jq -r '.start.line')
    message=$(echo "$finding" | jq -r '.extra.message')
    fix=$(echo "$finding" | jq -r '.extra.fix // "Not provided"')
    
    # Extract metadata safely
    metadata=$(echo "$finding" | jq -r '.extra.metadata // "{}"')
    
    # Use helper function to safely extract array/string fields
    cwe=$(echo "$metadata" | jq -r 'if .cwe? then if .cwe | type == "array" then .cwe | join(", ") else .cwe end else "N/A" end')
    owasp=$(echo "$metadata" | jq -r 'if .owasp? then if .owasp | type == "array" then .owasp | join(", ") else .owasp end else "N/A" end')
    category=$(echo "$metadata" | jq -r '.category // "N/A"')
    technology=$(echo "$metadata" | jq -r 'if .technology? then if .technology | type == "array" then .technology | join(", ") else .technology end else "N/A" end')
    confidence=$(echo "$metadata" | jq -r '.confidence // "N/A"')
    references=$(echo "$metadata" | jq -r 'if .references? then if .references | type == "array" then .references | join(", ") else .references end else "N/A" end')
    source=$(echo "$metadata" | jq -r '.source // "N/A"')
    
    # Escape HTML in code blocks and messages
    message=$(echo "$message" | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g')
    fix=$(echo "$fix" | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g')

    cat <<ROW >> "$REPORT_HTML"
    <tr class="severity-$severity">
      <td><strong>${check_id}</strong></td>
      <td>${path}</td>
      <td>${line}</td>
      <td>
        <details>
          <summary>${message}</summary>
          <div class="metadata">
            <div class="metadata-item"><strong>Category:</strong> ${category}</div>
            <div class="metadata-item"><strong>Technology:</strong> ${technology}</div>
            <div class="metadata-item"><strong>Confidence:</strong> ${confidence}</div>
            <div class="metadata-item"><strong>CWE:</strong> ${cwe}</div>
            <div class="metadata-item"><strong>OWASP:</strong> ${owasp}</div>
            <div class="metadata-item"><strong>Rule Source:</strong> ${source}</div>
            <div class="metadata-item"><strong>References:</strong> ${references}</div>
          </div>
          <p><strong>Suggested Fix:</strong></p>
          <pre><code>${fix}</code></pre>
        </details>
      </td>
    </tr>
ROW
  done

  echo "</table>" >> "$REPORT_HTML"
}

# Render all sections (Semgrep uses ERROR, WARNING, INFO)
render_section "ERROR" "Error" "error"
render_section "WARNING" "Warning" "warning" 
render_section "INFO" "Info" "info"

# Add summary statistics
TOTAL_ISSUES=$(jq '.results | length' "$RAW_JSON" 2>/dev/null || echo "0")
ERROR_COUNT=$(jq -r '[.results[] | select(.extra.severity == "ERROR")] | length' "$RAW_JSON" 2>/dev/null || echo "0")
WARNING_COUNT=$(jq -r '[.results[] | select(.extra.severity == "WARNING")] | length' "$RAW_JSON" 2>/dev/null || echo "0")
INFO_COUNT=$(jq -r '[.results[] | select(.extra.severity == "INFO")] | length' "$RAW_JSON" 2>/dev/null || echo "0")

cat <<EOF >> "$REPORT_HTML"
<div style="background: white; padding: 20px; border-radius: 5px; margin-top: 20px;">
  <h3>Scan Summary</h3>
  <p><strong>Total Findings:</strong> $TOTAL_ISSUES</p>
  <p><strong>Error Issues:</strong> $ERROR_COUNT</p>
  <p><strong>Warning Issues:</strong> $WARNING_COUNT</p>
  <p><strong>Info Issues:</strong> $INFO_COUNT</p>
  <p><strong>Scan Completed:</strong> $(date)</p>
</div>
EOF

# End HTML
cat <<EOF >> "$REPORT_HTML"
</body>
</html>
EOF

print_info "Reports generated:"
ls -lh "$RAW_JSON" "$SAST_JSON" "$REPORT_MD" "$REPORT_HTML"