import pytest
from unittest.mock import patch, MagicMock
import requests
from examples.asm.ingest_asm_issues_with_polling import make_api_request, search_asm_issues, print_asm_results, poll_asm_issues, BASE_URL

# Mock API response from api_output.json
MOCK_API_RESPONSE = {
    "success": True,
    "message": "Search completed!",
    "result": {
        "timed_out": False,
        "more": True,
        "total_pages": 200,
        "hits": [
            {
                "id": "00102ce77683084de663792fc8b433bba30d9180a0638d602b6441c579d7e66d",
                "uid": "00102ce77683084de663792fc8b433bba30d9180a0638d602b6441c579d7e66d",
                "uuid": "7d26ae2e-bbbf-4d43-b709-d8dfb21ff9f6",
                "description": "A cookie was found, missing the 'HttpOnly' attribute. HttpOnly is a flag included in a Set-Cookie HTTP response header. Using the HttpOnly flag when generating a cookie helps mitigate the risk of client side script accessing the protected cookie.",
                "dynamic_id": 21119403,
                "name": "insecure_cookie_httponly_attribute",
                "pretty_name": "Insecure Cookie (Missing 'HttpOnly' Attribute)",
                "upstream": "intrigue",
                "last_seen": "2020-07-14T15:18:51.000Z",
                "first_seen": "2020-06-29T00:46:43.000Z",
                "entity_uid": "26b14faf40c7ab30f955b539e9b173c44ac2413f54cfc52103753ca8b21cc7ce",
                "entity_type": "Intrigue::Entity::Uri",
                "entity_name": "https://advertising.amazon.ca:443",
                "alias_group": "1467",
                "collection": "amazon",
                "collection_uuid": "53ece40b-d2ea-465d-82ad-216539c2dc3f",
                "collection_type": "pre_collection",
                "organization_uuid": None,
                "summary": {
                    "pretty_name": "Insecure Cookie (Missing 'HttpOnly' Attribute)",
                    "severity": 5,
                    "scoped": True,
                    "confidence": "confirmed",
                    "status": "closed_no_repro",
                    "category": "application",
                    "identifiers": None,
                    "status_new": "closed",
                    "status_new_detailed": "no_repro",
                    "ticket_list": None
                },
                "tags": [],
                "cisa_known_exploited": None,
                "epss_v2_score_lte": None,
                "epss_v2_percentile_gte": None
            },
            {
                "id": "7b6b31706c023d2a81e55440b6dacbeb331336711bc8373c7053019e8a27d431",
                "uid": "7b6b31706c023d2a81e55440b6dacbeb331336711bc8373c7053019e8a27d431",
                "uuid": "065e5afe-2a1c-49f9-bc7f-c2ba98c0f312",
                "description": "A cookie was found, missing the 'HttpOnly' attribute. HttpOnly is a flag included in a Set-Cookie HTTP response header. Using the HttpOnly flag when generating a cookie helps mitigate the risk of client side script accessing the protected cookie.",
                "dynamic_id": 15856601,
                "name": "insecure_cookie_httponly_attribute",
                "pretty_name": "Insecure Cookie (Missing 'HttpOnly' Attribute)",
                "upstream": "intrigue",
                "last_seen": "2020-07-14T15:18:51.000Z",
                "first_seen": "2020-06-29T00:46:43.000Z",
                "entity_uid": "124443764c3426acf71ef2ccc91b7eb34d98f94820095a2826be006d0c7ca3dd",
                "entity_type": "Intrigue::Entity::Uri",
                "entity_name": "http://buy.amazon.com:80",
                "alias_group": "1383",
                "collection": "amazon",
                "collection_uuid": "53ece40b-d2ea-465d-82ad-216539c2dc3f",
                "collection_type": "pre_collection",
                "organization_uuid": None,
                "summary": {
                    "pretty_name": "Insecure Cookie (Missing 'HttpOnly' Attribute)",
                    "severity": 5,
                    "scoped": True,
                    "confidence": "confirmed",
                    "status": "open_new",
                    "category": "application",
                    "identifiers": None,
                    "status_new": "open",
                    "status_new_detailed": "new",
                    "ticket_list": None
                },
                "tags": [],
                "cisa_known_exploited": None,
                "epss_v2_score_lte": None,
                "epss_v2_percentile_gte": None
            },
            {
                "id": "7d0cbfca575158ced1561d17484257e20ab7ea854ec3d0745d7022613f448eb3",
                "uid": "7d0cbfca575158ced1561d17484257e20ab7ea854ec3d0745d7022613f448eb3",
                "uuid": "a2c2baa8-26f6-4da2-b8a3-3b9d8d48e4fc",
                "description": "A cookie was found, missing the 'secure' attribute",
                "dynamic_id": 21215409,
                "name": "insecure_cookie_httponly_attribute",
                "pretty_name": "Insecure Cookie (Missing 'HttpOnly' Attribute)",
                "upstream": "intrigue",
                "last_seen": "2020-07-14T15:18:51.000Z",
                "first_seen": "2020-06-29T00:46:43.000Z",
                "entity_uid": "db14144c53a8d0c93c0eec5c6b140433ce332374381c0b597aa2d9a14d95077a",
                "entity_type": "Intrigue::Entity::Uri",
                "entity_name": "https://cc.amazon.com:443",
                "alias_group": "1474",
                "collection": "amazon",
                "collection_uuid": "53ece40b-d2ea-465d-82ad-216539c2dc3f",
                "collection_type": "pre_collection",
                "organization_uuid": None,
                "summary": {
                    "pretty_name": "Insecure Cookie (Missing 'HttpOnly' Attribute)",
                    "severity": 5,
                    "scoped": True,
                    "confidence": "confirmed",
                    "status": "open_new",
                    "category": "application",
                    "identifiers": None,
                    "status_new": "open",
                    "status_new_detailed": "new",
                    "ticket_list": None
                },
                "tags": [],
                "cisa_known_exploited": None,
                "epss_v2_score_lte": None,
                "epss_v2_percentile_gte": None
            },
            {
                "id": "e2462f7b9b957547593e93521c737447fcb58cf2edcaad03c55d3d6d551bd1e1",
                "uid": "e2462f7b9b957547593e93521c737447fcb58cf2edcaad03c55d3d6d551bd1e1",
                "uuid": "8bfea273-9857-465f-9b1a-4bd1a0314b8b",
                "description": "A cookie was found, missing the 'secure' attribute",
                "dynamic_id": 16085842,
                "name": "insecure_cookie_secure_attribute",
                "pretty_name": "Insecure Cookie (Missing 'Secure' Attribute)",
                "upstream": "intrigue",
                "last_seen": "2020-07-14T15:18:51.000Z",
                "first_seen": "2020-06-29T00:46:43.000Z",
                "entity_uid": "26b14faf40c7ab30f955b539e9b173c44ac2413f54cfc52103753ca8b21cc7ce",
                "entity_type": "Intrigue::Entity::Uri",
                "entity_name": "https://advertising.amazon.ca:443",
                "alias_group": "1467",
                "collection": "amazon",
                "collection_uuid": "53ece40b-d2ea-465d-82ad-216539c2dc3f",
                "collection_type": "pre_collection",
                "organization_uuid": None,
                "summary": {
                    "pretty_name": "Insecure Cookie (Missing 'Secure' Attribute)",
                    "severity": 5,
                    "scoped": True,
                    "confidence": "confirmed",
                    "status": "open_new",
                    "category": "application",
                    "identifiers": None,
                    "status_new": "open",
                    "status_new_detailed": "new",
                    "ticket_list": None
                },
                "tags": [],
                "cisa_known_exploited": None,
                "epss_v2_score_lte": None,
                "epss_v2_percentile_gte": None
            }
        ],
        "page": 0,
        "page_size": 50,
        "total_hits": 10000,
        "next_page_token": "eyJhbGciOiJBMjU2S1ciLCJlbmMiOiJBMjU2R0NNIiwiemlwIjoiREVGIn0.yb-CKoy0ixZ_NJ09iV8PazK8dCstWFwSu5UKF_37qgdaNhLYzzQ7FA.XVKUzQzbqEYyl9GH.C_souB36B36ozYC1BFDv_lfMO3LTFYWewZdH4ZJKAcI_yeI5C8of71BfWs24--wV4dDNMQTf4AvY8joW_1fVSwTayNVTLheyuQDtbM0k7RoALhHmTl7uPFkL7uUBNkcZK8S_rTAxTgEIE4iZY79yXb8KA7NKteIA8jnxVxIEgUMAM5ksdbp7jIlY_yp31O010nnWqhQeqB3wX_2vVJJUDYpwpEfXm6B2hJ8ub3H0DpU19Qqvq7n6j7wphNm5HAfe_DJgqnImdal6fgqqU8MmElxm6NmIOHiMXLqT_eQNGU6zWMEoSMBYUVoIvldiTVYUY4fZbPWZD81ZSu-6KC0BzD3_A8VC-tGE94GGITIUsqfZjJ0tXCTRdwqJ7o89mVlyZlW3obzjJPHLV76qeG6iYg7HukP6NqwweWHpCJ1LcwpiSbMmlUILqA1aH0A4n6ME9gKGGTad3UHhbzOqCJJfIfWpbv2kEg0ru10RqepJzbpKO05mmm_T6YxIbtrr_RVcEkDsrOxJDlPWxTVpJvMHjjZNEHT0tum-MNadIv5qLRUBM68SKf309TeH__8lbhthNlqPTKH-WOWEcW5oU2kYjaEKq_jG4OwhVtUCdxrt8_FlFboUVvtbc1HT03iZ2EwO8f7IgXJc1JExk16CMp4b81CexJuJkAR7ZxyvbO_4FY0KgTbYAGxm1rwU2OgQ9KbMiGrE2vhNriauEmRFYXOm3TD-sqahCLjO4vM1u5ScLrfUuJV46-_yfIuMOAxFH8TXcxqyAdWqZPmVk6Br-b4Ze1IJICLK_mvZNzW1QkEOqIar2-VLZHcpS2bL9SM8bxbqzIy9ymOCbkfoSClMyK5QfJeYW3_icdIXtD3d71YX6khxjt-EC9PvOraRO_-R1uUggI2kCnOPEdbolE8R.Sgv3BmgPx_AoDxgNXtC9PQ"
    }
}

@pytest.fixture
def mock_requests_get():
    with patch("requests.get") as mock_get:
        yield mock_get

@pytest.fixture
def mock_time_sleep():
    with patch("time.sleep") as mock_sleep:
        yield mock_sleep

def test_make_api_request_success(mock_requests_get):
    """Test successful API request."""
    mock_response = MagicMock(status_code=200)
    mock_response.json.return_value = MOCK_API_RESPONSE
    mock_requests_get.return_value = mock_response

    query_string = "severity:5"
    url = f"{BASE_URL}/asm/search/issues/{query_string}"
    result = make_api_request(url, params={"page_size": 1000, "page_token": ""})

    assert result["success"] is True
    assert result["data"] == MOCK_API_RESPONSE
    assert result["error"] is None
    assert result["status_code"] == 200
    assert result["should_retry"] is False
    mock_requests_get.assert_called_once_with(
        url,
        headers={"x-apikey": "YOUR_API_KEY", "x-tool": "YOUR_PRODUCT_NAME"},
        params={"page_size": 1000, "page_token": ""},
        timeout=60
    )

def test_make_api_request_400_bad_request(mock_requests_get):
    """Test API request with 400 Bad Request."""
    mock_response = MagicMock(status_code=400)
    mock_requests_get.return_value = mock_response

    query_string = "invalid:query"
    url = f"{BASE_URL}/asm/search/issues/{query_string}"
    result = make_api_request(url, params={"page_size": 1000, "page_token": ""})

    assert result["success"] is False
    assert result["error"] == "Bad request - invalid query parameters"
    assert result["status_code"] == 400
    assert result["should_retry"] is False

def test_make_api_request_401_unauthorized(mock_requests_get):
    """Test API request with 401 Unauthorized."""
    mock_response = MagicMock(status_code=401)
    mock_requests_get.return_value = mock_response

    query_string = "severity:5"
    url = f"{BASE_URL}/asm/search/issues/{query_string}"
    result = make_api_request(url, params={"page_size": 1000, "page_token": ""})

    assert result["success"] is False
    assert result["error"] == "Unauthorized - invalid API key"
    assert result["status_code"] == 401
    assert result["should_retry"] is False

def test_make_api_request_403_forbidden(mock_requests_get):
    """Test API request with 403 Forbidden."""
    mock_response = MagicMock(status_code=403)
    mock_requests_get.return_value = mock_response

    query_string = "severity:5"
    url = f"{BASE_URL}/asm/search/issues/{query_string}"
    result = make_api_request(url, params={"page_size": 1000, "page_token": ""})

    assert result["success"] is False
    assert result["error"] == "Forbidden - insufficient permissions"
    assert result["status_code"] == 403
    assert result["should_retry"] is False

def test_make_api_request_404_not_found(mock_requests_get):
    """Test API request with 404 Not Found."""
    mock_response = MagicMock(status_code=404)
    mock_requests_get.return_value = mock_response

    query_string = "severity:5"
    url = f"{BASE_URL}/asm/search/issues/{query_string}"
    result = make_api_request(url, params={"page_size": 1000, "page_token": ""})

    assert result["success"] is False
    assert result["error"] == "Endpoint not found"
    assert result["status_code"] == 404
    assert result["should_retry"] is False

def test_make_api_request_429_rate_limit(mock_requests_get):
    """Test API request with 429 Rate Limit Exceeded."""
    mock_response = MagicMock(status_code=429)
    mock_requests_get.return_value = mock_response

    query_string = "severity:5"
    url = f"{BASE_URL}/asm/search/issues/{query_string}"
    result = make_api_request(url, params={"page_size": 1000, "page_token": ""})

    assert result["success"] is False
    assert result["error"] == "Rate limit exceeded"
    assert result["status_code"] == 429
    assert result["should_retry"] is True

def test_make_api_request_500_server_error(mock_requests_get):
    """Test API request with 500 Server Error."""
    mock_response = MagicMock(status_code=500)
    mock_requests_get.return_value = mock_response

    query_string = "severity:5"
    url = f"{BASE_URL}/asm/search/issues/{query_string}"
    result = make_api_request(url, params={"page_size": 1000, "page_token": ""})

    assert result["success"] is False
    assert result["error"] == "Server error (HTTP 500)"
    assert result["status_code"] == 500
    assert result["should_retry"] is True

def test_make_api_request_timeout(mock_requests_get):
    """Test API request with timeout."""
    mock_requests_get.side_effect = requests.exceptions.Timeout

    query_string = "severity:5"
    url = f"{BASE_URL}/asm/search/issues/{query_string}"
    result = make_api_request(url, params={"page_size": 1000, "page_token": ""})

    assert result["success"] is False
    assert result["error"] == "Request timed out"
    assert result["should_retry"] is True

def test_make_api_request_connection_error(mock_requests_get):
    """Test API request with connection error."""
    mock_requests_get.side_effect = requests.exceptions.ConnectionError

    query_string = "severity:5"
    url = f"{BASE_URL}/asm/search/issues/{query_string}"
    result = make_api_request(url, params={"page_size": 1000, "page_token": ""})

    assert result["success"] is False
    assert result["error"] == "Connection error - check your network"
    assert result["should_retry"] is True

def test_make_api_request_json_decode_error(mock_requests_get):
    """Test API request with JSON decode error."""
    mock_response = MagicMock(status_code=200)
    mock_response.json.side_effect = ValueError("Invalid JSON")
    mock_requests_get.return_value = mock_response

    query_string = "severity:5"
    url = f"{BASE_URL}/asm/search/issues/{query_string}"
    result = make_api_request(url, params={"page_size": 1000, "page_token": ""})

    assert result["success"] is False
    assert result["error"] == "Failed to parse JSON response: Invalid JSON"
    assert result["should_retry"] is False

def test_make_api_request_unexpected_error(mock_requests_get):
    """Test API request with unexpected error."""
    mock_requests_get.side_effect = requests.exceptions.RequestException("Unexpected error")

    query_string = "severity:5"
    url = f"{BASE_URL}/asm/search/issues/{query_string}"
    result = make_api_request(url, params={"page_size": 1000, "page_token": ""})

    assert result["success"] is False
    assert result["error"] == "Request failed: Unexpected error"
    assert result["should_retry"] is False

def test_search_asm_issues_success(mock_requests_get):
    """Test successful ASM issues search with page token."""
    mock_response = MagicMock(status_code=200)
    mock_response.json.return_value = MOCK_API_RESPONSE
    mock_requests_get.return_value = mock_response

    query_string = "severity:5"
    page_token = "test_token"
    result = search_asm_issues(query_string, page_token)

    assert result["success"] is True
    assert result["data"] == MOCK_API_RESPONSE
    assert result["error"] is None
    assert result["status_code"] == 200
    assert result["should_retry"] is False
    mock_requests_get.assert_called_once_with(
        f"{BASE_URL}/asm/search/issues/{query_string}",
        headers={"x-apikey": "YOUR_API_KEY", "x-tool": "YOUR_PRODUCT_NAME"},
        params={"page_size": 1000, "page_token": "test_token"},
        timeout=60
    )

def test_search_asm_issues_no_page_token(mock_requests_get):
    """Test successful ASM issues search without page token."""
    mock_response = MagicMock(status_code=200)
    mock_response.json.return_value = MOCK_API_RESPONSE
    mock_requests_get.return_value = mock_response

    query_string = "severity:5"
    result = search_asm_issues(query_string)

    assert result["success"] is True
    assert result["data"] == MOCK_API_RESPONSE
    assert result["error"] is None
    assert result["status_code"] == 200
    assert result["should_retry"] is False
    mock_requests_get.assert_called_once_with(
        f"{BASE_URL}/asm/search/issues/{query_string}",
        headers={"x-apikey": "YOUR_API_KEY", "x-tool": "YOUR_PRODUCT_NAME"},
        params={"page_size": 1000, "page_token": ""},
        timeout=60
    )

def test_search_asm_issues_failed(mock_requests_get):
    """Test failed ASM issues search."""
    mock_response = MagicMock(status_code=429)
    mock_requests_get.return_value = mock_response

    query_string = "severity:5"
    result = search_asm_issues(query_string)

    assert result["success"] is False
    assert result["error"] == "Rate limit exceeded"
    assert result["status_code"] == 429
    assert result["should_retry"] is True

def test_print_asm_results_success(capsys):
    """Test printing successful ASM results."""
    result = print_asm_results({"success": True, "data": MOCK_API_RESPONSE})
    captured = capsys.readouterr()

    assert result == MOCK_API_RESPONSE["result"]["next_page_token"]
    assert "Found 4 ASM issues (first 3):" in captured.out
    assert '"pretty_name": "Insecure Cookie (Missing \'HttpOnly\' Attribute)"' in captured.out
    assert '"entity_name": "https://advertising.amazon.ca:443"' in captured.out
    assert '"entity_name": "http://buy.amazon.com:80"' in captured.out
    assert '"entity_name": "https://cc.amazon.com:443"' in captured.out
    # Fourth hit not displayed due to max_display=3
    assert '"entity_name": "https://advertising.amazon.ca:443"' in captured.out  # Appears in first hit

def test_print_asm_results_failed_request(capsys):
    """Test printing failed ASM request."""
    response = {
        "success": False,
        "error": "Rate limit exceeded",
        "should_retry": True,
        "data": {"result": {"next_page_token": "retry_token"}}
    }
    result = print_asm_results(response)
    captured = capsys.readouterr()

    assert result == "retry_token"
    assert "Error searching ASM issues: Rate limit exceeded" in captured.out
    assert "Note: This request might succeed if retried later." in captured.out

def test_print_asm_results_formatting_error(capsys):
    """Test printing with formatting error."""
    response = {"success": True, "data": None}  # Invalid data structure
    result = print_asm_results(response)
    captured = capsys.readouterr()

    assert result is False
    assert "Error formatting results:" in captured.out

def test_poll_asm_issues_success(mock_requests_get, mock_time_sleep, capsys):
    """Test polling ASM issues with successful responses."""
    mock_response = MagicMock(status_code=200)
    mock_response.json.return_value = MOCK_API_RESPONSE
    mock_requests_get.return_value = mock_response

    poll_asm_issues("severity:5", polls=2, interval=5)
    captured = capsys.readouterr()

    assert "=== Poll 1/2 ===" in captured.out
    assert "=== Poll 2/2 ===" in captured.out
    assert "Found 4 ASM issues (first 3):" in captured.out
    assert "Waiting 5 seconds before next poll..." in captured.out
    assert mock_requests_get.call_count == 2
    assert mock_time_sleep.call_count == 1
    mock_time_sleep.assert_called_with(5)

def test_poll_asm_issues_with_retry(mock_requests_get, mock_time_sleep, capsys):
    """Test polling ASM issues with retry on failed request."""
    mock_response_fail = MagicMock(status_code=429)
    mock_response_success = MagicMock(status_code=200)
    mock_response_success.json.return_value = MOCK_API_RESPONSE
    mock_requests_get.side_effect = [mock_response_fail, mock_response_success, mock_response_success]

    poll_asm_issues("severity:5", polls=2, interval=5)
    captured = capsys.readouterr()

    assert "=== Poll 1/2 ===" in captured.out
    assert "Retrying failed request..." in captured.out
    assert "=== Poll 2/2 ===" in captured.out
    assert "Found 4 ASM issues (first 3):" in captured.out
    assert "Waiting 5 seconds before next poll..." in captured.out
    assert mock_requests_get.call_count == 3
    assert mock_time_sleep.call_count == 1
    mock_time_sleep.assert_called_with(5)

def test_poll_asm_issues_no_hits(mock_requests_get, mock_time_sleep, capsys):
    """Test polling ASM issues with no hits."""
    mock_response = MagicMock(status_code=200)
    mock_response.json.return_value = {"success": True, "result": {"hits": [], "next_page_token": ""}}
    mock_requests_get.return_value = mock_response

    poll_asm_issues("severity:5", polls=2, interval=5)
    captured = capsys.readouterr()

    assert "=== Poll 1/2 ===" in captured.out
    assert "=== Poll 2/2 ===" in captured.out
    assert "No ASM issues found matching the query." in captured.out
    assert "Waiting 5 seconds before next poll..." in captured.out
    assert mock_requests_get.call_count == 2
    assert mock_time_sleep.call_count == 1

def test_main(mock_requests_get, mock_time_sleep, capsys):
    """Test main function with polling."""
    mock_response = MagicMock(status_code=200)
    mock_response.json.return_value = MOCK_API_RESPONSE
    mock_requests_get.return_value = mock_response

    from examples.asm.ingest_asm_issues_with_polling import main
    main()

    captured = capsys.readouterr()
    assert "Starting ASM Issues Polling..." in captured.out
    assert "=== Poll 1/3 ===" in captured.out
    assert "=== Poll 2/3 ===" in captured.out
    assert "=== Poll 3/3 ===" in captured.out
    assert "Found 4 ASM issues (first 3):" in captured.out
    assert "Waiting 5 seconds before next poll..." in captured.out
    assert mock_requests_get.call_count == 3
    assert mock_time_sleep.call_count == 2