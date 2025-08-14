import pytest
import os
import json
import requests
import base64
from unittest.mock import patch, mock_open, MagicMock
from examples.automatic_and_manual_enrichment.enrich_url import (
    get_cache_filename,
    make_api_request,
    get_url_report,
    print_url_report,
    CACHE_DIR,
    BASE_URL
)

# Sample URL and its base64-encoded ID from api_output.json
URL = "https://www.youtube.com/"
URL_ID = base64.urlsafe_b64encode(URL.encode()).decode().rstrip("=")
MOCK_API_RESPONSE = {
    "data": {
        "id": URL_ID,
        "type": "url",
        "links": {
            "self": f"https://www.virustotal.com/api/v3/urls/{URL_ID}"
        },
        "attributes": {
            "tld": "com",
            "first_submission_date": 1557160080,
            "last_final_url": "https://www.somedomain.com/this/is/my/url",
            "last_http_response_code": 200,
            "last_analysis_date": 1738938094,
            "threat_severity": {
                "version": "U3",
                "threat_severity_level": "SEVERITY_NONE",
                "threat_severity_data": {},
                "last_analysis_date": "1738938703",
                "level_description": "No severity score data"
            },
            "redirection_chain": [
                "http://www.somedomain.com/this/is/my/url"
            ],
            "total_votes": {
                "harmless": 1,
                "malicious": 1
            },
            "last_http_response_content_length": 114,
            "url": "http://www.somedomain.com/this/is/my/url",
            "times_submitted": 66,
            "last_analysis_stats": {
                "malicious": 0,
                "suspicious": 1,
                "undetected": 28,
                "harmless": 67,
                "timeout": 0
            },
            "last_http_response_headers": {
                "Content-Length": "114",
                "Content-Type": "text/html",
                "Date": "Fri, 07 Feb 2025 14:26:36 GMT"
            },
            "title": "somedomain.com",
            "reputation": 0,
            "threat_names": [],
            "has_content": False,
            "favicon": {
                "raw_md5": "f3e260b62c4b891753fd57bf5fd075cc",
                "dhash": "e08c9a3b23a2ccf8"
            },
            "last_http_response_content_sha256": "6dc9c7fc93bb488bb0520a6c780a8d3c0fb5486a4711aca49b4c53fac7393023",
            "last_modification_date": 1738953881,
            "gti_assessment": {
                "severity": {
                    "value": "SEVERITY_NONE"
                },
                "contributing_factors": {
                    "safebrowsing_verdict": "harmless",
                    "gti_confidence_score": 3
                },
                "threat_score": {
                    "value": 1
                },
                "verdict": {
                    "value": "VERDICT_UNDETECTED"
                },
                "description": "This indicator did not match our detection criteria and there is currently no evidence of malicious activity."
            }
        }
    }
}

MOCK_CACHE_FILE = os.path.join(CACHE_DIR, f"url_{URL_ID}_cache_file.json")

@pytest.fixture
def mock_requests_get():
    with patch("requests.get") as mock_get:
        yield mock_get

@pytest.fixture
def mock_os_path_exists():
    with patch("os.path.exists") as mock_exists:
        yield mock_exists

@pytest.fixture
def mock_open_file():
    with patch("builtins.open", mock_open()) as mock_file:
        yield mock_file

@pytest.fixture
def mock_os_makedirs():
    with patch("os.makedirs") as mock_mkdir:
        yield mock_mkdir

@pytest.fixture
def mock_json_dump():
    with patch("json.dump") as mock_dump:
        yield mock_dump

def test_get_cache_filename():
    """Test cache filename generation for URL ID."""
    expected = os.path.join(CACHE_DIR, f"url_{URL_ID}_cache_file.json")
    result = get_cache_filename(URL_ID)
    assert result == expected, f"Expected cache filename {expected}, got {result}"

def test_make_api_request_success(mock_requests_get):
    """Test successful API request."""
    mock_response = MagicMock(status_code=200)
    mock_response.json.return_value = MOCK_API_RESPONSE
    mock_requests_get.return_value = mock_response

    result = make_api_request(f"{BASE_URL}/urls/{URL_ID}")

    assert result["success"] is True
    assert result["data"] == MOCK_API_RESPONSE
    assert result["error"] is None
    assert result["status_code"] == 200
    assert result["should_retry"] is False
    mock_requests_get.assert_called_once_with(
        f"{BASE_URL}/urls/{URL_ID}",
        headers={"x-apikey": "YOUR_API_KEY", "x-tool": "YOUR_PRODUCT_NAME"},
        params=None,
        timeout=60
    )

def test_make_api_request_400_bad_request(mock_requests_get):
    """Test API request with 400 Bad Request."""
    mock_response = MagicMock(status_code=400)
    mock_requests_get.return_value = mock_response

    result = make_api_request(f"{BASE_URL}/urls/{URL_ID}")

    assert result["success"] is False
    assert result["error"] == "Bad request - invalid URL or parameters"
    assert result["status_code"] == 400
    assert result["should_retry"] is False

def test_make_api_request_401_unauthorized(mock_requests_get):
    """Test API request with 401 Unauthorized."""
    mock_response = MagicMock(status_code=401)
    mock_requests_get.return_value = mock_response

    result = make_api_request(f"{BASE_URL}/urls/{URL_ID}")

    assert result["success"] is False
    assert result["error"] == "Unauthorized - invalid API key"
    assert result["status_code"] == 401
    assert result["should_retry"] is False

def test_make_api_request_403_forbidden(mock_requests_get):
    """Test API request with 403 Forbidden."""
    mock_response = MagicMock(status_code=403)
    mock_requests_get.return_value = mock_response

    result = make_api_request(f"{BASE_URL}/urls/{URL_ID}")

    assert result["success"] is False
    assert result["error"] == "Forbidden - insufficient permissions"
    assert result["status_code"] == 403
    assert result["should_retry"] is False

def test_make_api_request_404_not_found(mock_requests_get):
    """Test API request with 404 Not Found."""
    mock_response = MagicMock(status_code=404)
    mock_requests_get.return_value = mock_response

    result = make_api_request(f"{BASE_URL}/urls/{URL_ID}")

    assert result["success"] is False
    assert result["error"] == "URL not found in the database"
    assert result["status_code"] == 404
    assert result["should_retry"] is False

def test_make_api_request_429_rate_limit(mock_requests_get):
    """Test API request with 429 Rate Limit Exceeded."""
    mock_response = MagicMock(status_code=429)
    mock_requests_get.return_value = mock_response

    result = make_api_request(f"{BASE_URL}/urls/{URL_ID}")

    assert result["success"] is False
    assert result["error"] == "Rate limit exceeded"
    assert result["status_code"] == 429
    assert result["should_retry"] is True

def test_make_api_request_500_server_error(mock_requests_get):
    """Test API request with 500 Server Error."""
    mock_response = MagicMock(status_code=500)
    mock_requests_get.return_value = mock_response

    result = make_api_request(f"{BASE_URL}/urls/{URL_ID}")

    assert result["success"] is False
    assert result["error"] == "Server error (HTTP 500)"
    assert result["status_code"] == 500
    assert result["should_retry"] is True

def test_make_api_request_timeout(mock_requests_get):
    """Test API request with timeout."""
    mock_requests_get.side_effect = requests.exceptions.Timeout

    result = make_api_request(f"{BASE_URL}/urls/{URL_ID}")

    assert result["success"] is False
    assert result["error"] == "Request timed out"
    assert result["should_retry"] is True

def test_make_api_request_connection_error(mock_requests_get):
    """Test API request with connection error."""
    mock_requests_get.side_effect = requests.exceptions.ConnectionError

    result = make_api_request(f"{BASE_URL}/urls/{URL_ID}")

    assert result["success"] is False
    assert result["error"] == "Connection error - check your network"
    assert result["should_retry"] is True

def test_make_api_request_json_decode_error(mock_requests_get):
    """Test API request with JSON decode error."""
    mock_response = MagicMock(status_code=200)
    mock_response.json.side_effect = ValueError("Invalid JSON")
    mock_requests_get.return_value = mock_response

    result = make_api_request(f"{BASE_URL}/urls/{URL_ID}")

    assert result["success"] is False
    assert result["error"] == "Failed to parse JSON response: Invalid JSON"
    assert result["should_retry"] is False

def test_make_api_request_unexpected_error(mock_requests_get):
    """Test API request with unexpected error."""
    mock_requests_get.side_effect = requests.exceptions.RequestException("Unexpected error")

    result = make_api_request(f"{BASE_URL}/urls/{URL_ID}")

    assert result["success"] is False
    assert result["error"] == "Request failed: Unexpected error"
    assert result["should_retry"] is False

def test_get_url_report_from_cache(mock_os_path_exists, mock_open_file):
    """Test fetching URL report from cache."""
    mock_os_path_exists.return_value = True
    mock_open_file().read.return_value = json.dumps(MOCK_API_RESPONSE)

    result = get_url_report(URL)

    assert result["success"] is True
    assert result["data"] == MOCK_API_RESPONSE
    assert result["error"] is None
    assert result["status_code"] == 200
    assert result["should_retry"] is False
    mock_open_file.assert_called_with(MOCK_CACHE_FILE, 'r')

def test_get_url_report_cache_io_error(mock_os_path_exists, mock_open_file, mock_requests_get):
    """Test cache read error, falling back to API."""
    mock_os_path_exists.return_value = True
    mock_open_file.side_effect = IOError("Cannot read file")
    mock_response = MagicMock(status_code=200)
    mock_response.json.return_value = MOCK_API_RESPONSE
    mock_requests_get.return_value = mock_response

    result = get_url_report(URL)

    assert result["success"] is True
    assert result["data"] == MOCK_API_RESPONSE
    mock_requests_get.assert_called_once()

def test_get_url_report_cache_json_error(mock_os_path_exists, mock_open_file, mock_requests_get):
    """Test cache read with JSON decode error, falling back to API."""
    mock_os_path_exists.return_value = True
    mock_open_file().read.side_effect = json.JSONDecodeError("Invalid JSON", "", 0)
    mock_response = MagicMock(status_code=200)
    mock_response.json.return_value = MOCK_API_RESPONSE
    mock_requests_get.return_value = mock_response

    result = get_url_report(URL)

    assert result["success"] is True
    assert result["data"] == MOCK_API_RESPONSE
    mock_requests_get.assert_called_once()

def test_get_url_report_no_cache_api_success(mock_os_path_exists, mock_requests_get, mock_open_file, mock_os_makedirs, mock_json_dump):
    """Test fetching URL report from API with successful cache save."""
    mock_os_path_exists.return_value = False
    mock_response = MagicMock(status_code=200)
    mock_response.json.return_value = MOCK_API_RESPONSE
    mock_requests_get.return_value = mock_response

    result = get_url_report(URL)

    assert result["success"] is True
    assert result["data"] == MOCK_API_RESPONSE
    mock_os_makedirs.assert_called_with(CACHE_DIR, exist_ok=True)
    mock_open_file.assert_called_with(MOCK_CACHE_FILE, 'w')
    mock_json_dump.assert_called_once_with(MOCK_API_RESPONSE, mock_open_file(), indent=2)

def test_get_url_report_no_cache_cache_write_error(mock_os_path_exists, mock_requests_get, mock_open_file, mock_os_makedirs):
    """Test API success but cache write failure."""
    mock_os_path_exists.return_value = False
    mock_response = MagicMock(status_code=200)
    mock_response.json.return_value = MOCK_API_RESPONSE
    mock_requests_get.return_value = mock_response
    mock_open_file.side_effect = IOError("Cannot write file")

    result = get_url_report(URL)

    assert result["success"] is True
    assert result["data"] == MOCK_API_RESPONSE
    mock_os_makedirs.assert_called_with(CACHE_DIR, exist_ok=True)
    mock_open_file.assert_called_with(MOCK_CACHE_FILE, 'w')

def test_get_url_report_invalid_url():
    """Test URL report with invalid URL encoding."""
    invalid_url = "\uD800"  # Invalid Unicode character
    result = get_url_report(invalid_url)

    assert result["success"] is False
    assert "Failed to encode URL" in result["error"]
    assert result["should_retry"] is False

def test_print_url_report_success(capsys):
    """Test printing a successful URL report."""
    result = print_url_report({"success": True, "data": MOCK_API_RESPONSE}, URL)
    captured = capsys.readouterr()

    assert result is None  # Function does not explicitly return a value
    assert f"URL Threat Intelligence Report for {URL}" in captured.out
    assert f"https://www.virustotal.com/gui/url/{URL_ID}" in captured.out
    assert "Verdict: CLEAN" in captured.out
    assert "GTI Assessment:" in captured.out
    assert "severity: {'value': 'SEVERITY_NONE'}" in captured.out
    assert "Full JSON Report" in captured.out
    assert json.dumps(MOCK_API_RESPONSE, indent=2) in captured.out

def test_print_url_report_failed_request(capsys):
    """Test printing a failed URL report request."""
    result = print_url_report({"success": False, "error": "API error", "should_retry": True}, URL)
    captured = capsys.readouterr()

    assert result is None  # Function does not explicitly return a value
    assert f"Error fetching report for {URL}: API error" in captured.out
    assert "Note: This request might succeed if retried later." in captured.out

def test_print_url_report_no_data(capsys):
    """Test printing a report with no data."""
    result = print_url_report({"success": True, "data": {}}, URL)
    captured = capsys.readouterr()

    assert result is None  # Function does not explicitly return a value
    assert f"URL Threat Intelligence Report for {URL}" in captured.out
    assert "Verdict: CLEAN" in captured.out  # No malicious detections

def test_print_url_report_processing_error(capsys):
    """Test printing a report with processing error."""
    result = print_url_report({"success": True, "data": None}, URL)
    captured = capsys.readouterr()

    assert result is None  # Function does not explicitly return a value
    assert f"Error processing report" in captured.out

def test_print_url_report_malicious(capsys):
    """Test printing a report with malicious detections."""
    malicious_response = MOCK_API_RESPONSE.copy()
    malicious_response["data"]["attributes"]["last_analysis_stats"]["malicious"] = 5
    result = print_url_report({"success": True, "data": malicious_response}, URL)
    captured = capsys.readouterr()

    assert result is None  # Function does not explicitly return a value
    assert f"URL Threat Intelligence Report for {URL}" in captured.out
    assert "Verdict: MALICIOUS" in captured.out
    assert "Malicious detections: 5" in captured.out

def test_main_retry_logic(mock_os_path_exists, mock_requests_get, capsys):
    """Test main function retry logic for failed requests."""
    mock_os_path_exists.return_value = False
    mock_response_fail = MagicMock(status_code=429)
    mock_response_success = MagicMock(status_code=200)
    mock_response_success.json.return_value = MOCK_API_RESPONSE
    mock_requests_get.side_effect = [mock_response_fail, mock_response_success]

    with patch("examples.automatic_and_manual_enrichment.enrich_url.get_url_report") as mock_get_url_report, \
         patch("examples.automatic_and_manual_enrichment.enrich_url.print_url_report") as mock_print_url_report:
        mock_get_url_report.side_effect = [
            {"success": False, "error": "Rate limit exceeded", "should_retry": True},
            {"success": True, "data": MOCK_API_RESPONSE}
        ]
        mock_print_url_report.return_value = None
        from examples.automatic_and_manual_enrichment.enrich_url import main
        main()

    captured = capsys.readouterr()
    assert "Starting analysis for: https://www.youtube.com/" in captured.out
    assert "Fetching URL analysis report..." in captured.out
    assert "Retrying failed request..." in captured.out
    mock_print_url_report.assert_called_with(
        {"success": True, "data": MOCK_API_RESPONSE}, URL
    )