import pytest
from unittest.mock import patch, MagicMock
import json
import requests
from examples.threat_list_and_ioc_stream_ingestion.ingest_ioc_stream import make_api_request, get_ioc_stream, print_ioc_stream, main, BASE_URL, GTI_API_KEY, X_TOOL_HEADER

# Load mock API response from the provided JSON
MOCK_API_RESPONSE = {
    "data": [
        {
            "id": "4c80542e8806fa18f2e6d0b46fa703b772ab3198e19362539eaad2608b184caf",
            "type": "file",
            "links": {
                "self": "https://www.virustotal.com/api/v3/files/4c80542e8806fa18f2e6d0b46fa703b772ab3198e19362539eaad2608b184caf"
            },
            "attributes": {
                "last_modification_date": 1755155372,
                "last_submission_date": 1755155019,
                "sha1": "ae6c29120d898ca67f25f9c33b45679dc9bdb9ab",
                "meaningful_name": "_4c80542e8806fa18f2e6d0b46fa703b772ab3198e19362539eaad2608b184caf.elf",
                "available_tools": [],
                "first_submission_date": 1755154554,
                "telfhash": "t129e0ab04be318a2888cb5b70fd6d0374a511132116628710cf60c7e0543f058a30ee8a",
                "unique_sources": 2,
                "reputation": -12,
                "tlsh": "T1AF4319457D918A2AC6E413B6B77F42AD332163B9E2CB3313D8140B587A8B45F4F67B81",
                "downloadable": bool(True),
                "size": 60076,
                "md5": "23e928bb28a5c0b2981523d06b261199",
                "vhash": "092ac2abc8211f80b6dda09de8a244c1",
                "magic": "ELF 32-bit LSB executable, ARM, EABI4 version 1 (SYSV), dynamically linked, interpreter /lib/ld-uClibc.so.0, with debug_info, not stripped",
                "times_submitted": 2,
                "last_analysis_stats": {
                    "malicious": 18,
                    "suspicious": 0,
                    "undetected": 36,
                    "harmless": 0,
                    "timeout": 11,
                    "confirmed-timeout": 0,
                    "failure": 0
                },
                "gti_assessment": {
                    "gti_confidence_score": 90,
                    "associated_malware_configuration": bool(True),
                    "malicious_sandbox_verdict": bool(True),
                    "threat_score": {
                        "value": 30
                    },
                    "severity": {
                        "value": "SEVERITY_LOW"
                    },
                    "description": "This indicator is malicious (low severity). It was detected by sandbox analysis, indicating suspicious behavior, contains known malware configurations, it is contained within a collection provided by the Google Threat Intelligence team, or a trusted partner or security researcher and analysis confirms configuration consistent with a well-known malware family."
                }
            }
        }
    ],
    "meta": {
        "cursor": "eJwNzNFugyAUgOFXQohLb2eUNV0OBgWOctfariK0waWNSvbw8-K__P4_24Xva4gvfMYzch4VjcVAwls-g4MsLuiveNNhvtDQNv6kWwzsjLDVXfCSeGpY5EBybbqxNhX_UKZpdj-3XRSmMkx18fems9mycLqUVf5zXCmw9QBqyISq9vpcHNeD_YIECEygJpAa1yN3kIwHZRyU97wuZYJpWKwqvEU-AvaZnTQR6nOBVDzsY39RufVqdGKCDab72st_P3BLUg==",
        "count": 2545
    },
    "links": {
        "self": "https://www.virustotal.com/api/v3/ioc_stream",
        "next": "https://www.virustotal.com/api/v3/ioc_stream?cursor=eJwNzNFugyAUgOFXQohLb2eUNV0OBgWOctfariK0waWNSvbw8-K__P4_24Xva4gvfMYzch4VjcVAwls-g4MsLuiveNNhvtDQNv6kWwzsjLDVXfCSeGpY5EBybbqxNhX_UKZpdj-3XRSmMkx18fems9mycLqUVf5zXCmw9QBqyISq9vpcHNeD_YIECEygJpAa1yN3kIwHZRyU97wuZYJpWKwqvEU-AvaZnTQR6nOBVDzsY39RufVqdGKCDab72st_P3BLUg%3D%3D"
    }
}

@pytest.fixture
def mock_requests():
    with patch("requests.get") as mock_request:
        yield mock_request

def test_make_api_request_success(mock_requests):
    mock_response = MagicMock(status_code=200)
    mock_response.json.return_value = MOCK_API_RESPONSE
    mock_requests.return_value = mock_response

    result = make_api_request(f"{BASE_URL}/ioc_stream")

    assert result["success"] is True
    assert result["data"] == MOCK_API_RESPONSE
    assert result["error"] is None
    assert result["status_code"] == 200
    assert result["should_retry"] is False
    mock_requests.assert_called_once_with(
        f"{BASE_URL}/ioc_stream",
        headers={"x-apikey": GTI_API_KEY, "x-tool": X_TOOL_HEADER},
        params=None,
        timeout=60
    )

def test_make_api_request_with_params(mock_requests):
    mock_response = MagicMock(status_code=200)
    mock_response.json.return_value = MOCK_API_RESPONSE
    mock_requests.return_value = mock_response
    params = {"cursor": MOCK_API_RESPONSE["meta"]["cursor"]}

    result = make_api_request(f"{BASE_URL}/ioc_stream", params=params)

    assert result["success"] is True
    assert result["data"] == MOCK_API_RESPONSE
    assert result["error"] is None
    assert result["status_code"] == 200
    assert result["should_retry"] is False
    mock_requests.assert_called_once_with(
        f"{BASE_URL}/ioc_stream",
        headers={"x-apikey": GTI_API_KEY, "x-tool": X_TOOL_HEADER},
        params=params,
        timeout=60
    )

def test_make_api_request_400_bad_request(mock_requests):
    mock_response = MagicMock(status_code=400)
    mock_requests.return_value = mock_response

    result = make_api_request(f"{BASE_URL}/ioc_stream")

    assert result["success"] is False
    assert result["error"] == "Bad request - invalid parameters"
    assert result["status_code"] == 400
    assert result["should_retry"] is False

def test_make_api_request_401_unauthorized(mock_requests):
    mock_response = MagicMock(status_code=401)
    mock_requests.return_value = mock_response

    result = make_api_request(f"{BASE_URL}/ioc_stream")

    assert result["success"] is False
    assert result["error"] == "Unauthorized - invalid API key"
    assert result["status_code"] == 401
    assert result["should_retry"] is False

def test_make_api_request_403_forbidden(mock_requests):
    mock_response = MagicMock(status_code=403)
    mock_requests.return_value = mock_response

    result = make_api_request(f"{BASE_URL}/ioc_stream")

    assert result["success"] is False
    assert result["error"] == "Forbidden - insufficient permissions"
    assert result["status_code"] == 403
    assert result["should_retry"] is False

def test_make_api_request_404_not_found(mock_requests):
    mock_response = MagicMock(status_code=404)
    mock_requests.return_value = mock_response

    result = make_api_request(f"{BASE_URL}/ioc_stream")

    assert result["success"] is False
    assert result["error"] == "Endpoint not found"
    assert result["status_code"] == 404
    assert result["should_retry"] is False

def test_make_api_request_429_rate_limit(mock_requests):
    mock_response = MagicMock(status_code=429)
    mock_requests.return_value = mock_response

    result = make_api_request(f"{BASE_URL}/ioc_stream")

    assert result["success"] is False
    assert result["error"] == "Rate limit exceeded"
    assert result["status_code"] == 429
    assert result["should_retry"] is True

def test_make_api_request_500_server_error(mock_requests):
    mock_response = MagicMock(status_code=500)
    mock_requests.return_value = mock_response

    result = make_api_request(f"{BASE_URL}/ioc_stream")

    assert result["success"] is False
    assert result["error"] == "Server error (HTTP 500)"
    assert result["status_code"] == 500
    assert result["should_retry"] is True

def test_make_api_request_timeout(mock_requests):
    mock_requests.side_effect = requests.exceptions.Timeout

    result = make_api_request(f"{BASE_URL}/ioc_stream")

    assert result["success"] is False
    assert result["error"] == "Request timed out"
    assert result["should_retry"] is True

def test_make_api_request_connection_error(mock_requests):
    mock_requests.side_effect = requests.exceptions.ConnectionError

    result = make_api_request(f"{BASE_URL}/ioc_stream")

    assert result["success"] is False
    assert result["error"] == "Connection error - check your network"
    assert result["should_retry"] is True

def test_make_api_request_json_decode_error(mock_requests):
    mock_response = MagicMock(status_code=200)
    mock_response.json.side_effect = ValueError("Invalid JSON")
    mock_requests.return_value = mock_response

    result = make_api_request(f"{BASE_URL}/ioc_stream")

    assert result["success"] is False
    assert result["error"] == "Failed to parse JSON response: Invalid JSON"
    assert result["should_retry"] is False

def test_make_api_request_unexpected_error(mock_requests):
    mock_requests.side_effect = requests.exceptions.RequestException("Unexpected error")

    result = make_api_request(f"{BASE_URL}/ioc_stream")

    assert result["success"] is False
    assert result["error"] == "Request failed: Unexpected error"
    assert result["should_retry"] is False

def test_get_ioc_stream_success(mock_requests):
    mock_response = MagicMock(status_code=200)
    mock_response.json.return_value = MOCK_API_RESPONSE
    mock_requests.return_value = mock_response

    result = get_ioc_stream()

    assert result["success"] is True
    assert result["data"] == MOCK_API_RESPONSE
    assert result["error"] is None
    assert result["status_code"] == 200
    assert result["should_retry"] is False
    mock_requests.assert_called_once_with(
        f"{BASE_URL}/ioc_stream",
        headers={"x-apikey": GTI_API_KEY, "x-tool": X_TOOL_HEADER},
        params=None,
        timeout=60
    )

def test_get_ioc_stream_rate_limit(mock_requests):
    mock_response = MagicMock(status_code=429)
    mock_requests.return_value = mock_response

    result = get_ioc_stream()

    assert result["success"] is False
    assert result["error"] == "Rate limit exceeded"
    assert result["status_code"] == 429
    assert result["should_retry"] is True

def test_get_ioc_stream_not_found(mock_requests):
    mock_response = MagicMock(status_code=404)
    mock_requests.return_value = mock_response

    result = get_ioc_stream()

    assert result["success"] is False
    assert result["error"] == "Endpoint not found"
    assert result["status_code"] == 404
    assert result["should_retry"] is False

def test_print_ioc_stream_success(capsys):
    response = {
        "success": True,
        "data": MOCK_API_RESPONSE,
        "error": None,
        "status_code": 200,
        "should_retry": False
    }

    print_ioc_stream(response, max_display=1)

    captured = capsys.readouterr()
    assert "Received 1 new IOCs" in captured.out
    assert "Displaying top 1 IOCs:" in captured.out
    assert json.dumps(MOCK_API_RESPONSE["data"][:1], indent=2) in captured.out

def test_print_ioc_stream_empty_iocs(capsys):
    response = {
        "success": True,
        "data": {"data": []},
        "error": None,
        "status_code": 200,
        "should_retry": False
    }

    print_ioc_stream(response)

    captured = capsys.readouterr()
    assert "No new IOCs received." in captured.out

def test_print_ioc_stream_failure(capsys):
    response = {
        "success": False,
        "data": None,
        "error": "Rate limit exceeded",
        "status_code": 429,
        "should_retry": True
    }

    print_ioc_stream(response)

    captured = capsys.readouterr()
    assert "Error fetching IOC stream: Rate limit exceeded" in captured.out
    assert "This request might succeed if retried later." in captured.out

def test_print_ioc_stream_invalid_data(capsys):
    response = {
        "success": True,
        "data": {},
        "error": None,
        "status_code": 200,
        "should_retry": False
    }

    print_ioc_stream(response)

    captured = capsys.readouterr()
    assert "No new IOCs received." in captured.out

def test_main_success(mock_requests, capsys):
    mock_response = MagicMock(status_code=200)
    mock_response.json.return_value = MOCK_API_RESPONSE
    mock_requests.side_effect = [mock_response]

    main()

    captured = capsys.readouterr()
    assert "Fetching latest IOC stream from Google Threat Intelligence..." in captured.out
    assert "Received 1 new IOCs" in captured.out
    assert "Displaying top 1 IOCs:" in captured.out
    assert json.dumps(MOCK_API_RESPONSE["data"][:1], indent=2) in captured.out
    assert mock_requests.call_count == 1
    assert mock_requests.call_args_list[0][0][0] == f"{BASE_URL}/ioc_stream"

def test_main_retry_on_failure(mock_requests, capsys):
    mock_response_fail = MagicMock(status_code=429)
    mock_response_success = MagicMock(status_code=200)
    mock_response_success.json.return_value = MOCK_API_RESPONSE
    mock_requests.side_effect = [mock_response_fail, mock_response_success]

    main()

    captured = capsys.readouterr()
    assert "Fetching latest IOC stream from Google Threat Intelligence..." in captured.out
    assert "Retrying failed request..." in captured.out
    assert "Received 1 new IOCs" in captured.out
    assert "Displaying top 1 IOCs:" in captured.out
    assert json.dumps(MOCK_API_RESPONSE["data"][:1], indent=2) in captured.out
    assert mock_requests.call_count == 2
    assert mock_requests.call_args_list[0][0][0] == f"{BASE_URL}/ioc_stream"
    assert mock_requests.call_args_list[1][0][0] == f"{BASE_URL}/ioc_stream"

def test_main_failure_no_retry(mock_requests, capsys):
    mock_response = MagicMock(status_code=401)
    mock_requests.side_effect = [mock_response]

    main()

    captured = capsys.readouterr()
    assert "Fetching latest IOC stream from Google Threat Intelligence..." in captured.out
    assert "Error fetching IOC stream: Unauthorized - invalid API key" in captured.out
    assert "Retrying failed request..." not in captured.out
    assert mock_requests.call_count == 1
    assert mock_requests.call_args_list[0][0][0] == f"{BASE_URL}/ioc_stream"

def test_main_failure_with_retry(mock_requests, capsys):
    mock_response = MagicMock(status_code=429)
    mock_requests.side_effect = [mock_response, mock_response]

    main()

    captured = capsys.readouterr()
    assert "Fetching latest IOC stream from Google Threat Intelligence..." in captured.out
    assert "Retrying failed request..." in captured.out
    assert "Error fetching IOC stream: Rate limit exceeded" in captured.out
    assert "This request might succeed if retried later." in captured.out
    assert mock_requests.call_count == 2
    assert mock_requests.call_args_list[0][0][0] == f"{BASE_URL}/ioc_stream"
    assert mock_requests.call_args_list[1][0][0] == f"{BASE_URL}/ioc_stream"