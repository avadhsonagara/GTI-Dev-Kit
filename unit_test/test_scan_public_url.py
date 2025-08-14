from unittest.mock import patch, MagicMock
from requests.exceptions import Timeout
from typing import Dict

# Import the functions to test
from examples.file_and_url_scanning.public_scanning.scan_url import (
    make_api_request,
    submit_url_for_scanning,
    poll_analysis_status,
    get_url_report,
    scan_url_and_get_report,
    print_scan_report,
    MAX_POLLING_ATTEMPTS
)

SCAN_URL_RESPONSE = {
    "data": {
        "type": "analysis",
        "id": "u-9337405ca21d71c5db26b9982aea01707c95a925c8ef99f5a42e7dd29dc06f3d-1755151622",
        "links": {
            "self": "https://www.virustotal.com/api/v3/analyses/u-9337405ca21d71c5db26b9982aea01707c95a925c8ef99f5a42e7dd29dc06f3d-1755151622"
        }
    }
}

URL_ANALYSIS_RESPONSE = {
    "data": {
        "id": "u-9337405ca21d71c5db26b9982aea01707c95a925c8ef99f5a42e7dd29dc06f3d-1755151622",
        "type": "analysis",
        "links": {
            "self": "https://www.virustotal.com/api/v3/analyses/u-9337405ca21d71c5db26b9982aea01707c95a925c8ef99f5a42e7dd29dc06f3d-1755151622",
            "item": "https://www.virustotal.com/api/v3/urls/9337405ca21d71c5db26b9982aea01707c95a925c8ef99f5a42e7dd29dc06f3d"
        },
        "attributes": {
            "status": "queued",
            "date": 1755151622,
            "stats": {
                "malicious": 0,
                "suspicious": 0,
                "undetected": 0,
                "harmless": 0,
                "timeout": 0
            },
            "results": {}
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
        "type": "url",
        "links": {
            "self": "https://www.virustotal.com/api/v3/urls/9337405ca21d71c5db26b9982aea01707c95a925c8ef99f5a42e7dd29dc06f3d"
        },
        "attributes": {
            "threat_severity": {
                "version": "U3",
                "threat_severity_level": "SEVERITY_NONE",
                "threat_severity_data": {},
                "last_analysis_date": "1755132039",
                "level_description": "No severity score data"
            },
            "has_content": bool(False),
            "last_modification_date": 1755151651,
            "reputation": 1,
            "first_submission_date": 1291820392,
            "tags": [],
            "mandiant_ic_score": 11,
            "last_seen_itw_date": 1719244682,
            "total_votes": {
                "harmless": 1,
                "malicious": 0
            },
            "first_seen_itw_date": 1682090919,
            "url": "https://www.irctc.co.in/",
            "last_analysis_stats": {
                "malicious": 0,
                "suspicious": 0,
                "undetected": 30,
                "harmless": 67,
                "timeout": 0
            },
            "title": "",
            "last_final_url": "https://www.irctc.co.in/",
            "tld": "co.in",
            "last_submission_date": 1755151622,
            "times_submitted": 2126,
            "last_analysis_date": 1755151622,
            "categories": {
                "BitDefender": "travel",
                "Sophos": "travel",
                "Forcepoint ThreatSeeker": "travel",
                "Xcitium Verdict Cloud": "government & legal"
            },
            "threat_names": []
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
@patch('examples.file_and_url_scanning.public_scanning.scan_url.make_api_request')
def test_submit_url_for_scanning_success(mock_make_request):
    mock_make_request.return_value = {
        'success': True,
        'data': SCAN_URL_RESPONSE
    }
    result = submit_url_for_scanning("https://example.com")
    assert result['success'] is True
    assert result['data'] == SCAN_URL_RESPONSE
    
    # Check the call was made with the correct arguments
    args, kwargs = mock_make_request.call_args
    assert args[0] == "POST"
    assert args[1] == "urls"
    assert kwargs['data'] == {"url": "https://example.com"}

# Test cases for poll_analysis_status
@patch('examples.file_and_url_scanning.public_scanning.scan_url.make_api_request')
def test_poll_analysis_status_completed(mock_make_request):
    # Create a proper completed response structure
    completed_response = {
        'data': {
            'attributes': {
                'status': 'completed'
            },
        },
        'meta': {
            'url_info': {
                'id': '9337405ca21d71c5db26b9982aea01707c95a925c8ef99f5a42e7dd29dc06f3d'
            }
        }  
    }
    
    # Mock the API response
    mock_make_request.return_value = {
        'success': True,
        'data': completed_response
    }
    
    # Call the function
    result = poll_analysis_status("test_analysis_id")
    
    # Verify the results
    assert result['success'] is True
    assert result['data']['url_id'] == '9337405ca21d71c5db26b9982aea01707c95a925c8ef99f5a42e7dd29dc06f3d'

@patch('examples.file_and_url_scanning.public_scanning.scan_url.make_api_request')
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

@patch('examples.file_and_url_scanning.public_scanning.scan_url.make_api_request')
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
@patch('examples.file_and_url_scanning.public_scanning.scan_url.make_api_request')
def test_get_url_report_success(mock_make_request):
    mock_make_request.return_value = {
        'success': True,
        'data': URL_REPORT_RESPONSE
    }
    result = get_url_report("test_url_id")
    assert result['success'] is True
    assert result['data'] == URL_REPORT_RESPONSE

# Test cases for scan_url_and_get_report
@patch('examples.file_and_url_scanning.public_scanning.scan_url.get_url_report')
@patch('examples.file_and_url_scanning.public_scanning.scan_url.poll_analysis_status')
@patch('examples.file_and_url_scanning.public_scanning.scan_url.submit_url_for_scanning')
def test_scan_url_success(mock_submit, mock_poll, mock_report):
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
    
    result = scan_url_and_get_report("https://example.com")
    assert result == URL_REPORT_RESPONSE
    mock_submit.assert_called_once_with("https://example.com")
    mock_poll.assert_called_once_with(SCAN_URL_RESPONSE['data']['id'])
    mock_report.assert_called_once_with('test_url_id')

@patch('examples.file_and_url_scanning.public_scanning.scan_url.submit_url_for_scanning')
def test_scan_url_submit_failure(mock_submit):
    mock_submit.return_value = {
        'success': False,
        'error': 'Submission failed',
        'should_retry': False
    }
    result = scan_url_and_get_report("https://example.com")
    assert result is None

@patch('examples.file_and_url_scanning.public_scanning.scan_url.submit_url_for_scanning')
def test_scan_url_submit_retry_success(mock_submit):
    # First call fails with should_retry=True, second succeeds
    mock_submit.side_effect = [
        {'success': False, 'error': 'Temp error', 'should_retry': True},
        {'success': True, 'data': SCAN_URL_RESPONSE}
    ]
    
    with patch('examples.file_and_url_scanning.public_scanning.scan_url.poll_analysis_status'):
        with patch('examples.file_and_url_scanning.public_scanning.scan_url.get_url_report'):
            result = scan_url_and_get_report("https://example.com")
            assert result is not None
            assert mock_submit.call_count == 2

# Test cases for print_scan_report
def test_print_scan_report_valid(capsys):
    print_scan_report(URL_REPORT_RESPONSE)
    captured = capsys.readouterr()
    assert "URL Scan Report" in captured.out
    assert "Verdict" in captured.out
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
                }
            }
        }
    }
    print_scan_report(malicious_report)
    captured = capsys.readouterr()
    assert "MALICIOUS" in captured.out
    assert "Malicious detections: 5" in captured.out

# Test edge cases
def test_scan_url_no_analysis_id():
    with patch('examples.file_and_url_scanning.public_scanning.scan_url.submit_url_for_scanning') as mock_submit:
        mock_submit.return_value = {
            'success': True,
            'data': {'data': {}}  # No ID in response
        }
        result = scan_url_and_get_report("https://example.com")
        assert result is None

def test_scan_url_polling_no_url_id():
    with patch('examples.file_and_url_scanning.public_scanning.scan_url.submit_url_for_scanning') as mock_submit:
        mock_submit.return_value = {
            'success': True,
            'data': SCAN_URL_RESPONSE
        }
        with patch('examples.file_and_url_scanning.public_scanning.scan_url.poll_analysis_status') as mock_poll:
            mock_poll.return_value = {
                'success': True,
                'data': {}  # No URL ID in response
            }
            result = scan_url_and_get_report("https://example.com")
            assert result is None