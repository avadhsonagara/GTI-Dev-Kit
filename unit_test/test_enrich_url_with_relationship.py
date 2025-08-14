import pytest
import os
import json
import base64
import requests
from unittest.mock import patch, mock_open, MagicMock
from examples.automatic_and_manual_enrichment.enrich_url_with_relationship import (
    get_cache_filename,
    make_api_request,
    get_url_relationships,
    print_relationships,
    CACHE_DIR,
    BASE_URL,
    PARAMS
)

# Sample URL and its base64-encoded ID from api_output.json
URL = "https://www.youtube.com"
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
            "last_analysis_stats": {
                "malicious": 0,
                "suspicious": 0,
                "undetected": 26,
                "harmless": 71,
                "timeout": 0
            },
            "gti_assessment": {
                "contributing_factors": {
                    "malicious_sandbox_verdict": False,
                    "safebrowsing_verdict": "harmless",
                    "mandiant_confidence_score": 3,
                    "gti_confidence_score": 8,
                    "pervasive_indicator": True,
                    "associated_malware_configuration": True
                },
                "verdict": {
                    "value": "VERDICT_UNDETECTED"
                },
                "threat_score": {
                    "value": 1
                },
                "severity": {
                    "value": "SEVERITY_NONE"
                },
                "description": "This indicator did not match our detection criteria and there is currently no evidence of malicious activity."
            }
        },
        "relationships": {
            "related_threat_actors": {
                "data": [],
                "links": {
                    "self": f"https://www.virustotal.com/api/v3/urls/{URL_ID}/relationships/related_threat_actors?limit=20",
                    "related": f"https://www.virustotal.com/api/v3/urls/{URL_ID}/related_threat_actors"
                }
            },
            "software_toolkits": {
                "data": [],
                "links": {
                    "self": f"https://www.virustotal.com/api/v3/urls/{URL_ID}/relationships/software_toolkits?limit=20",
                    "related": f"https://www.virustotal.com/api/v3/urls/{URL_ID}/software_toolkits"
                }
            },
            "campaigns": {
                "data": [],
                "links": {
                    "self": f"https://www.virustotal.com/api/v3/urls/{URL_ID}/relationships/campaigns?limit=20",
                    "related": f"https://www.virustotal.com/api/v3/urls/{URL_ID}/campaigns"
                }
            },
            "comments": {
                "data": [
                    {
                        "type": "comment",
                        "id": f"u-{URL_ID}-231049ee"
                    }
                ],
                "meta": {
                    "cursor": "Cs8BChEKBGRhdGUSCQjd46yQy-3_AhK1AWoRc352aXJ1c3RvdGFsY2xvdWRynwELEgNVUkwiQGRiYWUyZDAyMDRhYTQ4OWUyMzRlYjJmOTAzYTAxMjdiMTdjNzEyMzg2NDI4Y2FiMTJiODZjNWY2OGFhNzU4NjcMCxIHQ29tbWVudCJJZGJhZTJkMDIwNGFhNDg5ZTIzNGViMmY5MDNhMDEyN2IxN2M3MTIzODY0MjhjYWIxMmI4NmM1ZjY4YWE3NTg2Ny1iZDIwOGQ0YQwYACAB"
                },
                "links": {
                    "self": f"https://www.virustotal.com/api/v3/urls/{URL_ID}/relationships/comments?limit=20",
                    "related": f"https://www.virustotal.com/api/v3/urls/{URL_ID}/comments",
                    "next": f"https://www.virustotal.com/api/v3/urls/{URL_ID}/relationships/comments?limit=20&cursor=Cs8BChEKBGRhdGUSCQjd46yQy-3_AhK1AWoRc352aXJ1c3RvdGFsY2xvdWRynwELEgNVUkwiQGRiYWUyZDAyMDRhYTQ4OWUyMzRlYjJmOTAzYTAxMjdiMTdjNzEyMzg2NDI4Y2FiMTJiODZjNWY2OGFhNzU4NjcMCxIHQ29tbWVudCJJZGJhZTJkMDIwNGFhNDg5ZTIzNGViMmY5MDNhMDEyN2IxN2M3MTIzODY0MjhjYWIxMmI4NmM1ZjY4YWE3NTg2Ny1iZDIwOGQ0YQwYACAB"
                }
            },
            "reports": {
                "data": [
                    {
                        "type": "collection",
                        "id": "report--815a1cc1c82742d68689ef6480d8f2ee2b385b3b288f2d890614e5522e492477"
                    }
                ],
                "links": {
                    "self": f"https://www.virustotal.com/api/v3/urls/{URL_ID}/relationships/reports?limit=20",
                    "related": f"https://www.virustotal.com/api/v3/urls/{URL_ID}/reports"
                }
            },
            "collections": {
                "data": [
                    {
                        "type": "collection",
                        "id": "106db14ba76f8f141db690f2e0182146ea89a3a7d3850a14b7730dc932014aa5"
                    },
                    {
                        "type": "collection",
                        "id": "212db69792038394b8ecdaf484fdf1260b839d97590acf7468d959f33578eefe"
                    },
                    {
                        "type": "collection",
                        "id": "21f77f0ed9ed633e1d2c54c3498daa404ef837caf3c63054cc9368aed6b206e0"
                    }
                ],
                "meta": {
                    "cursor": "eyJsaW1pdCI6IDIwLCAib2Zmc2V0IjogMjB9"
                },
                "links": {
                    "self": f"https://www.virustotal.com/api/v3/urls/{URL_ID}/relationships/collections?limit=20",
                    "related": f"https://www.virustotal.com/api/v3/urls/{URL_ID}/collections",
                    "next": f"https://www.virustotal.com/api/v3/urls/{URL_ID}/relationships/collections?limit=20&cursor=eyJsaW1pdCI6IDIwLCAib2Zmc2V0IjogMjB9"
                }
            },
            "malware_families": {
                "data": [
                    {
                        "type": "collection",
                        "id": "analysis_virustotal_zenbox_redlinestealer"
                    },
                    {
                        "type": "collection",
                        "id": "analysis_virustotal_zenbox_xworm"
                    }
                ],
                "links": {
                    "self": f"https://www.virustotal.com/api/v3/urls/{URL_ID}/relationships/malware_families?limit=20",
                    "related": f"https://www.virustotal.com/api/v3/urls/{URL_ID}/malware_families"
                }
            },
            "vulnerabilities": {
                "data": [],
                "links": {
                    "self": f"https://www.virustotal.com/api/v3/urls/{URL_ID}/relationships/vulnerabilities?limit=20",
                    "related": f"https://www.virustotal.com/api/v3/urls/{URL_ID}/vulnerabilities"
                }
            }
        }
    }
}

MOCK_CACHE_FILE = os.path.join(CACHE_DIR, f"url_{URL_ID}_relationships_cache.json")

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
    expected = os.path.join(CACHE_DIR, f"url_{URL_ID}_relationships_cache.json")
    result = get_cache_filename(URL_ID)
    assert result == expected, f"Expected cache filename {expected}, got {result}"

def test_make_api_request_success(mock_requests_get):
    """Test successful API request."""
    mock_response = MagicMock(status_code=200)
    mock_response.json.return_value = MOCK_API_RESPONSE
    mock_requests_get.return_value = mock_response

    result = make_api_request(f"{BASE_URL}/urls/{URL_ID}", params=PARAMS)

    assert result["success"] is True
    assert result["data"] == MOCK_API_RESPONSE
    assert result["error"] is None
    assert result["status_code"] == 200
    assert result["should_retry"] is False
    mock_requests_get.assert_called_once_with(
        f"{BASE_URL}/urls/{URL_ID}",
        headers={"x-apikey": "YOUR_API_KEY", "x-tool": "YOUR_PRODUCT_NAME"},
        params=PARAMS,
        timeout=60
    )

def test_make_api_request_400_bad_request(mock_requests_get):
    """Test API request with 400 Bad Request."""
    mock_response = MagicMock(status_code=400)
    mock_requests_get.return_value = mock_response

    result = make_api_request(f"{BASE_URL}/urls/{URL_ID}", params=PARAMS)

    assert result["success"] is False
    assert result["error"] == "Bad request - invalid URL or parameters."
    assert result["status_code"] == 400
    assert result["should_retry"] is False

def test_make_api_request_401_unauthorized(mock_requests_get):
    """Test API request with 401 Unauthorized."""
    mock_response = MagicMock(status_code=401)
    mock_requests_get.return_value = mock_response

    result = make_api_request(f"{BASE_URL}/urls/{URL_ID}", params=PARAMS)

    assert result["success"] is False
    assert result["error"] == "Unauthorized - check your API key."
    assert result["status_code"] == 401
    assert result["should_retry"] is False

def test_make_api_request_403_forbidden(mock_requests_get):
    """Test API request with 403 Forbidden."""
    mock_response = MagicMock(status_code=403)
    mock_requests_get.return_value = mock_response

    result = make_api_request(f"{BASE_URL}/urls/{URL_ID}", params=PARAMS)

    assert result["success"] is False
    assert result["error"] == "Forbidden - insufficient permissions."
    assert result["status_code"] == 403
    assert result["should_retry"] is False

def test_make_api_request_404_not_found(mock_requests_get):
    """Test API request with 404 Not Found."""
    mock_response = MagicMock(status_code=404)
    mock_requests_get.return_value = mock_response

    result = make_api_request(f"{BASE_URL}/urls/{URL_ID}", params=PARAMS)

    assert result["success"] is False
    assert result["error"] == "IP address not found."
    assert result["status_code"] == 404
    assert result["should_retry"] is False

def test_make_api_request_429_rate_limit(mock_requests_get):
    """Test API request with 429 Rate Limit Exceeded."""
    mock_response = MagicMock(status_code=429)
    mock_requests_get.return_value = mock_response

    result = make_api_request(f"{BASE_URL}/urls/{URL_ID}", params=PARAMS)

    assert result["success"] is False
    assert result["error"] == "Rate limit exceeded."
    assert result["status_code"] == 429
    assert result["should_retry"] is True

def test_make_api_request_500_server_error(mock_requests_get):
    """Test API request with 500 Server Error."""
    mock_response = MagicMock(status_code=500)
    mock_requests_get.return_value = mock_response

    result = make_api_request(f"{BASE_URL}/urls/{URL_ID}", params=PARAMS)

    assert result["success"] is False
    assert result["error"] == "Server error 500."
    assert result["status_code"] == 500
    assert result["should_retry"] is True

def test_make_api_request_timeout(mock_requests_get):
    """Test API request with timeout."""
    mock_requests_get.side_effect = requests.exceptions.Timeout

    result = make_api_request(f"{BASE_URL}/urls/{URL_ID}", params=PARAMS)

    assert result["success"] is False
    assert result["error"] == "Request timed out."
    assert result["should_retry"] is True

def test_make_api_request_connection_error(mock_requests_get):
    """Test API request with connection error."""
    mock_requests_get.side_effect = requests.exceptions.ConnectionError

    result = make_api_request(f"{BASE_URL}/urls/{URL_ID}", params=PARAMS)

    assert result["success"] is False
    assert result["error"] == "Connection error. Check your internet connection."
    assert result["should_retry"] is True

def test_make_api_request_unexpected_error(mock_requests_get):
    """Test API request with unexpected error."""
    mock_requests_get.side_effect = requests.exceptions.RequestException("Unexpected error")

    result = make_api_request(f"{BASE_URL}/urls/{URL_ID}", params=PARAMS)

    assert result["success"] is False
    assert result["error"] == "Unexpected error: Unexpected error"
    assert result["should_retry"] is False

def test_get_url_relationships_from_cache(mock_os_path_exists, mock_open_file):
    """Test fetching URL relationships from cache."""
    mock_os_path_exists.return_value = True
    mock_open_file().read.return_value = json.dumps(MOCK_API_RESPONSE)

    result = get_url_relationships(URL)

    assert result["success"] is True
    assert result["data"] == MOCK_API_RESPONSE
    mock_open_file.assert_called_with(MOCK_CACHE_FILE, 'r')

def test_get_url_relationships_cache_io_error(mock_os_path_exists, mock_open_file, mock_requests_get):
    """Test cache read error, falling back to API."""
    mock_os_path_exists.return_value = True
    mock_open_file.side_effect = IOError("Cannot read file")
    mock_response = MagicMock(status_code=200)
    mock_response.json.return_value = MOCK_API_RESPONSE
    mock_requests_get.return_value = mock_response

    result = get_url_relationships(URL)

    assert result["success"] is True
    assert result["data"] == MOCK_API_RESPONSE
    mock_requests_get.assert_called_once()

def test_get_url_relationships_cache_json_error(mock_os_path_exists, mock_open_file, mock_requests_get):
    """Test cache read with JSON decode error, falling back to API."""
    mock_os_path_exists.return_value = True
    mock_open_file().read.side_effect = json.JSONDecodeError("Invalid JSON", "", 0)
    mock_response = MagicMock(status_code=200)
    mock_response.json.return_value = MOCK_API_RESPONSE
    mock_requests_get.return_value = mock_response

    result = get_url_relationships(URL)

    assert result["success"] is True
    assert result["data"] == MOCK_API_RESPONSE
    mock_requests_get.assert_called_once()

def test_get_url_relationships_no_cache_api_success(mock_os_path_exists, mock_requests_get, mock_open_file, mock_os_makedirs, mock_json_dump):
    """Test fetching URL relationships from API with successful cache save."""
    mock_os_path_exists.return_value = False
    mock_response = MagicMock(status_code=200)
    mock_response.json.return_value = MOCK_API_RESPONSE
    mock_requests_get.return_value = mock_response

    result = get_url_relationships(URL)

    assert result["success"] is True
    assert result["data"] == MOCK_API_RESPONSE
    mock_os_makedirs.assert_called_with(CACHE_DIR, exist_ok=True)
    mock_open_file.assert_called_with(MOCK_CACHE_FILE, 'w')
    mock_json_dump.assert_called_once_with(MOCK_API_RESPONSE, mock_open_file(), indent=2)

def test_get_url_relationships_no_cache_cache_write_error(mock_os_path_exists, mock_requests_get, mock_open_file, mock_os_makedirs):
    """Test API success but cache write failure."""
    mock_os_path_exists.return_value = False
    mock_response = MagicMock(status_code=200)
    mock_response.json.return_value = MOCK_API_RESPONSE
    mock_requests_get.return_value = mock_response
    mock_open_file.side_effect = IOError("Cannot write file")

    result = get_url_relationships(URL)

    assert result["success"] is True
    assert result["data"] == MOCK_API_RESPONSE
    mock_os_makedirs.assert_called_with(CACHE_DIR, exist_ok=True)
    mock_open_file.assert_called_with(MOCK_CACHE_FILE, 'w')

def test_get_url_relationships_invalid_url():
    """Test URL relationships with invalid URL encoding."""
    invalid_url = "\uD800"  # Invalid Unicode character
    result = get_url_relationships(invalid_url)

    assert result["success"] is False
    assert "Failed to encode URL" in result["error"]
    assert result["should_retry"] is False

def test_print_relationships_success(capsys):
    """Test printing successful relationship data."""
    print_relationships({"success": True, "data": MOCK_API_RESPONSE}, URL)
    captured = capsys.readouterr()

    assert f"Relationship Summary for URL: {URL}" in captured.out
    assert "> Related Threat Actors:" in captured.out
    assert "- No related entities found." in captured.out
    assert "> Software Toolkits:" in captured.out
    assert "> Campaigns:" in captured.out
    assert "> Comments:" in captured.out
    assert f"- ID: u-{URL_ID}-231049ee | Type: comment" in captured.out
    assert "> Reports:" in captured.out
    assert "- ID: report--815a1cc1c82742d68689ef6480d8f2ee2b385b3b288f2d890614e5522e492477 | Type: collection" in captured.out
    assert "> Collections:" in captured.out
    assert "- ID: 106db14ba76f8f141db690f2e0182146ea89a3a7d3850a14b7730dc932014aa5 | Type: collection" in captured.out
    assert "- ID: 212db69792038394b8ecdaf484fdf1260b839d97590acf7468d959f33578eefe | Type: collection" in captured.out
    assert "- ID: 21f77f0ed9ed633e1d2c54c3498daa404ef837caf3c63054cc9368aed6b206e0 | Type: collection" in captured.out
    assert "> Malware Families:" in captured.out
    assert "- ID: analysis_virustotal_zenbox_redlinestealer | Type: collection" in captured.out
    assert "- ID: analysis_virustotal_zenbox_xworm | Type: collection" in captured.out
    assert "> Vulnerabilities:" in captured.out

def test_print_relationships_failed_request(capsys):
    """Test printing failed relationship request."""
    print_relationships({"success": False, "error": "API error", "should_retry": True}, URL)
    captured = capsys.readouterr()

    assert "Error: API error" in captured.out
    assert "Note: This request might succeed if retried later." in captured.out

def test_print_relationships_no_data(capsys):
    """Test printing with no relationship data."""
    print_relationships({"success": True, "data": {}}, URL)
    captured = capsys.readouterr()

    assert f"No relationships found for URL: {URL}" in captured.out

def test_print_relationships_empty_relationships(capsys):
    """Test printing with empty relationships."""
    print_relationships({"success": True, "data": {"data": {"relationships": {}}}}, URL)
    captured = capsys.readouterr()

    assert f"No relationships found for URL: {URL}" in captured.out

def test_main_retry_logic(mock_os_path_exists, mock_requests_get, capsys):
    """Test main function retry logic for failed requests."""
    mock_os_path_exists.return_value = False
    mock_response_fail = MagicMock(status_code=429)
    mock_response_success = MagicMock(status_code=200)
    mock_response_success.json.return_value = MOCK_API_RESPONSE
    mock_requests_get.side_effect = [mock_response_fail, mock_response_success]

    with patch("examples.automatic_and_manual_enrichment.enrich_url_with_relationship.get_url_relationships") as mock_get_url_relationships:
        mock_get_url_relationships.side_effect = [
            {"success": False, "error": "Rate limit exceeded.", "should_retry": True},
            {"success": True, "data": MOCK_API_RESPONSE}
        ]
        from examples.automatic_and_manual_enrichment.enrich_url_with_relationship import main
        main()

    captured = capsys.readouterr()
    assert f"Analyzing URL: {URL}" in captured.out
    assert "Retrying failed request..." in captured.out
    assert f"Relationship Summary for URL: {URL}" in captured.out
    assert f"Analysis completed for: {URL}" in captured.out
    assert "> Comments:" in captured.out
    assert f"- ID: u-{URL_ID}-231049ee | Type: comment" in captured.out
    assert "> Malware Families:" in captured.out
    assert "- ID: analysis_virustotal_zenbox_redlinestealer | Type: collection" in captured.out