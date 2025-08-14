import json
from unittest.mock import patch, MagicMock
from requests.exceptions import Timeout
from typing import Dict

# Import the functions to test
from examples.file_and_url_scanning.private_scanning.scan_url import (  # Replace with your actual module name
    make_api_request,
    submit_url_for_scanning,
    poll_analysis_status,
    get_url_report,
    scan_private_url_and_get_report,
    print_scan_report,
    POLLING_INTERVAL,
    MAX_POLLING_ATTEMPTS
)

SCAN_URL_RESPONSE = {
    "data": {
        "type": "private_analysis",
        "id": "ZDk4N2IxMjFhNTBiMDE3OGZhZWFmOTVhZDc3YzE3ODM6OTMzNzQwNWNhMjFkNzFjNWRiMjZiOTk4MmFlYTAxNzA3Yzk1YTkyNWM4ZWY5OWY1YTQyZTdkZDI5ZGMwNmYzZDoxNzU1MTUwNzU1",
        "links": {
            "self": "https://www.virustotal.com/api/v3/private/analyses/ZDk4N2IxMjFhNTBiMDE3OGZhZWFmOTVhZDc3YzE3ODM6OTMzNzQwNWNhMjFkNzFjNWRiMjZiOTk4MmFlYTAxNzA3Yzk1YTkyNWM4ZWY5OWY1YTQyZTdkZDI5ZGMwNmYzZDoxNzU1MTUwNzU1"
        }
    }
}

URL_ANALYSIS_RESPONSE = {
    "data": {
        "id": "ZDk4N2IxMjFhNTBiMDE3OGZhZWFmOTVhZDc3YzE3ODM6OTMzNzQwNWNhMjFkNzFjNWRiMjZiOTk4MmFlYTAxNzA3Yzk1YTkyNWM4ZWY5OWY1YTQyZTdkZDI5ZGMwNmYzZDoxNzU1MTUwNzU1",
        "type": "private_analysis",
        "links": {
            "self": "https://www.virustotal.com/api/v3/private/analyses/ZDk4N2IxMjFhNTBiMDE3OGZhZWFmOTVhZDc3YzE3ODM6OTMzNzQwNWNhMjFkNzFjNWRiMjZiOTk4MmFlYTAxNzA3Yzk1YTkyNWM4ZWY5OWY1YTQyZTdkZDI5ZGMwNmYzZDoxNzU1MTUwNzU1",
            "item": "https://www.virustotal.com/api/v3/private/urls/9337405ca21d71c5db26b9982aea01707c95a925c8ef99f5a42e7dd29dc06f3d"
        },
        "attributes": {
            "expiration": 1755237155,
            "status": "completed",
            "sandbox_configuration": {
                "sandboxes": [
                    20
                ]
            },
            "date": 1755150755
        }
    },
    "meta": {
        "url_info": {
            "id": "9337405ca21d71c5db26b9982aea01707c95a925c8ef99f5a42e7dd29dc06f3d",
            "url": "https://www.irctc.co.in/"
        }
    }
}

URL_REPORT_RESPONSE = {
    "data": {
        "id": "9337405ca21d71c5db26b9982aea01707c95a925c8ef99f5a42e7dd29dc06f3d",
        "type": "private_url",
        "links": {
            "self": "https://www.virustotal.com/api/v3/private/urls/9337405ca21d71c5db26b9982aea01707c95a925c8ef99f5a42e7dd29dc06f3d"
        },
        "attributes": {
            "outgoing_links": [],
            "html_meta": {},
            "url": "https://www.irctc.co.in/",
            "redirection_chain": [],
            "title": "",
            "tags": [],
            "tld": "co.in",
            "expiration": 1755237155,
            "last_final_url": "https://www.irctc.co.in/",
            "gti_assessment": {
                "verdict": {
                    "value": "VERDICT_UNDETECTED"
                },
                "contributing_factors": {
                    "safebrowsing_verdict": "harmless",
                    "pervasive_indicator": bool(True),
                    "gti_confidence_score": 38,
                    "mandiant_confidence_score": 11
                },
                "threat_score": {
                    "value": 1
                },
                "severity": {
                    "value": "SEVERITY_NONE"
                },
                "description": "This indicator did not match our detection criteria and there is currently no evidence of malicious activity."
            }
        }
    }
}

# Mock responses
def mock_successful_response(data: Dict = None, status_code: int = 200):
    mock_resp = MagicMock()
    mock_resp.status_code = status_code
    mock_resp.json.return_value = data or {}
    return mock_resp

def mock_error_response(status_code: int = 400):
    mock_resp = MagicMock()
    mock_resp.status_code = status_code
    mock_resp.json.return_value = {"error": "Test error"}
    return mock_resp

# Test cases for make_api_request
@patch('requests.request')
def test_make_api_request_success(mock_request):
    mock_request.return_value = mock_successful_response({"key": "value"})
    result = make_api_request("GET", "test_endpoint")
    assert result['success'] is True
    assert result['data'] == {"key": "value"}
    assert result['error'] is None
    assert result['status_code'] == 200

@patch('requests.request')
def test_make_api_request_400_error(mock_request):
    mock_request.return_value = mock_error_response(400)
    result = make_api_request("GET", "test_endpoint")
    assert result['success'] is False
    assert result['error'] == "Bad request - invalid URL or parameters"
    assert result['should_retry'] is False

@patch('requests.request')
def test_make_api_request_401_error(mock_request):
    mock_request.return_value = mock_error_response(401)
    result = make_api_request("GET", "test_endpoint")
    assert result['success'] is False
    assert result['error'] == "Unauthorized - invalid API key"
    assert result['should_retry'] is False

@patch('requests.request')
def test_make_api_request_timeout(mock_request):
    mock_request.side_effect = Timeout()
    result = make_api_request("GET", "test_endpoint")
    assert result['success'] is False
    assert result['error'] == "Request timed out"
    assert result['should_retry'] is True

# Test cases for submit_url_for_scanning
@patch('examples.file_and_url_scanning.private_scanning.scan_url.make_api_request')
def test_submit_url_for_scanning_success(mock_make_request):
    mock_make_request.return_value = {
        'success': True,
        'data': SCAN_URL_RESPONSE
    }
    result = submit_url_for_scanning("https://example.com")
    assert result['success'] is True
    assert result['data'] == SCAN_URL_RESPONSE
    
    # Check the basic call was made correctly without strict header checking
    args, kwargs = mock_make_request.call_args
    assert args[0] == "POST"
    assert args[1] == "private/urls"
    assert kwargs['data'] == {"url": "https://example.com"}

# Test cases for poll_analysis_status
@patch('examples.file_and_url_scanning.private_scanning.scan_url.make_api_request')
def test_poll_analysis_status_completed(mock_make_request):
    mock_make_request.return_value = {
        'success': True,
        'data': URL_ANALYSIS_RESPONSE
    }
    result = poll_analysis_status("test_analysis_id")
    assert result['success'] is True
    assert result['data']['url_id'] == "9337405ca21d71c5db26b9982aea01707c95a925c8ef99f5a42e7dd29dc06f3d"

@patch('examples.file_and_url_scanning.private_scanning.scan_url.make_api_request')
def test_poll_analysis_status_error(mock_make_request):
    mock_make_request.return_value = {
        'success': True,
        'data': {
            'data': {
                'attributes': {
                    'status': 'error'
                }
            }
        }
    }
    result = poll_analysis_status("test_analysis_id")
    assert result['success'] is False
    assert "error" in result['error']

@patch('examples.file_and_url_scanning.private_scanning.scan_url.make_api_request')
@patch('time.sleep')
def test_poll_analysis_status_max_attempts(mock_sleep, mock_make_request):
    mock_make_request.return_value = {
        'success': True,
        'data': {
            'data': {
                'attributes': {
                    'status': 'queued'
                }
            }
        }
    }
    result = poll_analysis_status("test_analysis_id")
    assert result['success'] is False
    assert "Max polling attempts" in result['error']
    assert mock_sleep.call_count == MAX_POLLING_ATTEMPTS - 1

# Test cases for get_url_report
@patch('examples.file_and_url_scanning.private_scanning.scan_url.make_api_request')
def test_get_url_report_success(mock_make_request):
    mock_make_request.return_value = {
        'success': True,
        'data': URL_REPORT_RESPONSE
    }
    result = get_url_report("test_url_id")
    assert result['success'] is True
    assert result['data'] == URL_REPORT_RESPONSE

# Test cases for scan_private_url_and_get_report
@patch('examples.file_and_url_scanning.private_scanning.scan_url.get_url_report')
@patch('examples.file_and_url_scanning.private_scanning.scan_url.poll_analysis_status')
@patch('examples.file_and_url_scanning.private_scanning.scan_url.submit_url_for_scanning')
def test_scan_private_url_success(mock_submit, mock_poll, mock_report):
    # Setup mock responses
    mock_submit.return_value = {
        'success': True,
        'data': SCAN_URL_RESPONSE
    }
    mock_poll.return_value = {
        'success': True,
        'data': {'url_id': 'test_url_id'}
    }
    mock_report.return_value = {
        'success': True,
        'data': URL_REPORT_RESPONSE
    }
    
    result = scan_private_url_and_get_report("https://example.com")
    assert result == URL_REPORT_RESPONSE
    mock_submit.assert_called_once_with("https://example.com")
    mock_poll.assert_called_once_with(SCAN_URL_RESPONSE['data']['id'])
    mock_report.assert_called_once_with('test_url_id')

@patch('examples.file_and_url_scanning.private_scanning.scan_url.submit_url_for_scanning')
def test_scan_private_url_submit_failure(mock_submit):
    mock_submit.return_value = {
        'success': False,
        'error': 'Submission failed',
        'should_retry': False
    }
    result = scan_private_url_and_get_report("https://example.com")
    assert result is None

@patch('examples.file_and_url_scanning.private_scanning.scan_url.submit_url_for_scanning')
def test_scan_private_url_submit_retry_success(mock_submit):
    # First call fails with should_retry=True, second succeeds
    mock_submit.side_effect = [
        {'success': False, 'error': 'Temp error', 'should_retry': True},
        {'success': True, 'data': SCAN_URL_RESPONSE}
    ]
    
    with patch('examples.file_and_url_scanning.private_scanning.scan_url.poll_analysis_status'):
        with patch('examples.file_and_url_scanning.private_scanning.scan_url.get_url_report'):
            result = scan_private_url_and_get_report("https://example.com")
            assert result is not None
            assert mock_submit.call_count == 2

# Test cases for print_scan_report
def test_print_scan_report_valid(capsys):
    print_scan_report(URL_REPORT_RESPONSE)
    captured = capsys.readouterr()
    assert "URL Scan Report" in captured.out
    assert "Verdict" in captured.out
    assert "GTI Assessment" in captured.out
    assert "Full JSON Report" in captured.out

def test_print_scan_report_invalid(capsys):
    print_scan_report({})
    captured = capsys.readouterr()
    assert "Invalid or empty scan report" in captured.out

def test_print_scan_report_malicious(capsys):
    malicious_report = {
        'data': {
            'attributes': {
                'last_analysis_stats': {
                    'malicious': 5,
                    'suspicious': 2
                },
                'gti_assessment': {
                    'verdict': {'value': 'VERDICT_MALICIOUS'}
                }
            }
        }
    }
    print_scan_report(malicious_report)
    captured = capsys.readouterr()
    assert "MALICIOUS" in captured.out
    assert "Malicious detections: 5" in captured.out