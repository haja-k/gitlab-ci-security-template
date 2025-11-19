#!/bin/sh
set -euo pipefail

# Install required tools
apk add --no-cache curl jq python3

# Get configuration from environment variables (set in .gitlab-ci.yml)
TARGET_URL="${TARGET_URL:-https://aivie-tnt.sains.com.my/apps}"
ZAP_API_URL="${ZAP_API_URL:-http://172.26.92.185:5000}"
SCAN_MODE="${SCAN_MODE:-baseline}"  # baseline, quick, or full
REPORT_FILENAME="zap-security-report.html"

# Function to create a fallback report
create_fallback_report() {
  local message="$1"
  echo "<html><head><title>ZAP Scan Report - Error</title></head><body>" > "$REPORT_FILENAME"
  echo "<h1>ZAP Security Scan Report</h1>" >> "$REPORT_FILENAME"
  echo "<p><strong>Status:</strong> Error</p>" >> "$REPORT_FILENAME"
  echo "<p><strong>Message:</strong> $message</p>" >> "$REPORT_FILENAME"
  echo "<p><strong>Target:</strong> $TARGET_URL</p>" >> "$REPORT_FILENAME"
  echo "<p><strong>Timestamp:</strong> $(date)</p>" >> "$REPORT_FILENAME"
  echo "</body></html>" >> "$REPORT_FILENAME"
  echo "Created fallback report: $REPORT_FILENAME"
}

# Health check first
echo "=== ZAP Health Check ==="
echo "ZAP Server: $ZAP_API_URL"
echo "Target URL: $TARGET_URL"
echo "Scan Mode: $SCAN_MODE"

if ! curl --max-time 10 --connect-timeout 5 -f "$ZAP_API_URL/health" 2>&1; then
  echo "WARNING: ZAP health check failed, but continuing..."
fi

# Initiate ZAP scan with new approach
echo ""
echo "=== Initiating ZAP Scan ==="

# Send scan request with mode parameter
if ! curl --max-time 60 --connect-timeout 10 -f \
     -H "Content-Type: application/json" \
     -d "{\"url\":\"$TARGET_URL\",\"mode\":\"$SCAN_MODE\"}" \
     "$ZAP_API_URL/scan" -o response.json 2>&1; then
  
  HTTP_CODE=$?
  echo "ERROR: Failed to initiate ZAP scan (curl exit code: $HTTP_CODE)"
  
  # Check if we got any response
  if [ -f response.json ] && [ -s response.json ]; then
    echo "Server response:"
    cat response.json
    ERROR_MSG=$(jq -r '.error // .message // "Unknown error"' response.json 2>/dev/null || echo "Could not parse error")
    create_fallback_report "Scan initiation failed: $ERROR_MSG"
  else
    create_fallback_report "Failed to connect to ZAP server at $ZAP_API_URL (curl exit $HTTP_CODE)"
  fi
  exit 1
fi

echo "API Response: $(cat response.json)"

# Extract status and report path
STATUS=$(jq -r '.status' response.json)
REPORT_PATH=$(jq -r '.report_path' response.json)
SCAN_ID=$(jq -r '.scan_id // "unknown"' response.json)

echo "Scan ID: $SCAN_ID"
echo "Scan Status: $STATUS"
echo "Report Path: $REPORT_PATH"

# Check if scan completed successfully
if [ "$STATUS" != "completed" ]; then
  echo ""
  echo "=== Scan Failed ==="
  echo "Status: $STATUS"
  
  # Try to get error details
  ERROR_MSG=$(jq -r '.error // .message // "No error message provided"' response.json)
  echo "Error: $ERROR_MSG"
  
  # Still try to download any available report
  if [ "$REPORT_PATH" != "null" ] && [ -n "$REPORT_PATH" ] && [ "$REPORT_PATH" != "" ]; then
    echo "Attempting to download partial report..."
    if curl --max-time 300 --connect-timeout 10 -f \
         "$ZAP_API_URL/download-report?report_path=$REPORT_PATH" \
         -o "$REPORT_FILENAME" 2>&1; then
      echo "Partial report downloaded successfully"
      ls -la "$REPORT_FILENAME"
      exit 1
    fi
  fi
  
  create_fallback_report "Scan failed: $ERROR_MSG (Status: $STATUS)"
  exit 1
fi
 
# Download the ZAP report
echo ""
echo "=== Downloading Report ==="
echo "Report path: $REPORT_PATH"

if ! curl --max-time 300 --connect-timeout 10 -f -L \
     "$ZAP_API_URL/download-report?report_path=$REPORT_PATH" \
     -o "$REPORT_FILENAME" 2>&1; then
  echo "ERROR: Failed to download report"
  create_fallback_report "Scan completed but report download failed from: $REPORT_PATH"
  exit 1
fi

# Verify the report
if [ ! -f "$REPORT_FILENAME" ]; then
  echo "ERROR: Report file was not created"
  create_fallback_report "Report file was not created after download"
  exit 1
fi

FILESIZE=$(stat -c%s "$REPORT_FILENAME" 2>/dev/null || echo "0")
if [ "$FILESIZE" -lt 100 ]; then
  echo "ERROR: Report file is too small ($FILESIZE bytes)"
  create_fallback_report "Report file too small ($FILESIZE bytes)"
  exit 1
fi

echo ""
echo "=== Scan Completed Successfully ==="
echo "Report: $REPORT_FILENAME"
echo "Size: $FILESIZE bytes"
ls -la "$REPORT_FILENAME"