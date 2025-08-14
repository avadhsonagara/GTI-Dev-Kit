import pytest
from unittest.mock import patch, MagicMock
from requests.exceptions import Timeout, ConnectionError
from typing import Dict

# Import the functions to test
from examples.file_and_url_scanning.public_scanning.scan_file import (  # Replace with your actual module name
    make_api_request,
    get_upload_url,
    upload_file,
    poll_analysis_status,
    get_file_report,
    scan_file_and_get_report,
    print_scan_report,
    MAX_DIRECT_UPLOAD_SIZE,
    POLLING_INTERVAL,
    MAX_POLLING_ATTEMPTS
)

ANALYSIS_RESPONSE = {
    "data": {
        "id": "YTA5NWI4ZDE1MTNhOWRkNDBhYjk5YTBmYzFmNjI4NWI6MTc1NTE0ODgwMQ==",
        "type": "analysis",
        "links": {
            "self": "https://www.virustotal.com/api/v3/analyses/YTA5NWI4ZDE1MTNhOWRkNDBhYjk5YTBmYzFmNjI4NWI6MTc1NTE0ODgwMQ==",
            "item": "https://www.virustotal.com/api/v3/files/f0de2e62ca270423aecf386b578668a3bcebd300f0bc794e667f6467d4792a3d"
        },
        "attributes": {
            "stats": {
                "malicious": 0,
                "suspicious": 0,
                "undetected": 0,
                "harmless": 0,
                "timeout": 0,
                "confirmed-timeout": 0,
                "failure": 0,
                "type-unsupported": 0
            },
            "date": 1755148801,
            "status": "queued",
            "results": {}
        }
    },
    "meta": {
        "file_info": {
            "sha256": "f0de2e62ca270423aecf386b578668a3bcebd300f0bc794e667f6467d4792a3d",
            "md5": "a095b8d1513a9dd40ab99a0fc1f6285b",
            "sha1": "f20aceb9bbe05c8f8c50369bc689385c3d616d73",
            "size": 206
        }
    }
}

REPORT_RESPONSE = {
    "data": {
        "id": "f0de2e62ca270423aecf386b578668a3bcebd300f0bc794e667f6467d4792a3d",
        "type": "file",
        "links": {
            "self": "https://www.virustotal.com/api/v3/files/f0de2e62ca270423aecf386b578668a3bcebd300f0bc794e667f6467d4792a3d"
        },
        "attributes": {
            "ssdeep": "6:rM3dUj1OViMd2hctdQyxXGqdWaT8Wu13Mp:rMNk1fc0ePxWqdWG8v3Mp",
            "size": 206,
            "downloadable": bool(False),
            "exiftool": {
                "MIMEType": "text/plain",
                "FileType": "TXT",
                "WordCount": "16",
                "LineCount": "16",
                "MIMEEncoding": "us-ascii",
                "FileTypeExtension": "txt",
                "Newlines": "Windows CRLF"
            },
            "last_analysis_stats": {
                "malicious": 0,
                "suspicious": 0,
                "undetected": 63,
                "harmless": 0,
                "timeout": 0,
                "confirmed-timeout": 0,
                "failure": 0,
                "type-unsupported": 14
            },
            "last_modification_date": 1755148850,
            "magika": "TXT",
            "last_submission_date": 1755148801,
            "times_submitted": 3,
            "available_tools": [],
            "sha1": "f20aceb9bbe05c8f8c50369bc689385c3d616d73",
            "type_extension": "txt",
            "meaningful_name": "github-recovery-codes.txt",
            "tlsh": "T1ECD02317F53767CD17CD2095570C5053093DC1F85D47CB255C37C606506D7339544836",
            "threat_severity": {
                "version": 5,
                "threat_severity_level": "SEVERITY_NONE",
                "threat_severity_data": {},
                "last_analysis_date": "1754909600",
                "level_description": "No severity score data"
            },
            "reputation": 0,
            "sha256": "f0de2e62ca270423aecf386b578668a3bcebd300f0bc794e667f6467d4792a3d",
            "unique_sources": 1,
            "last_analysis_date": 1755148801,
            "tags": [
                "text"
            ],
            "md5": "a095b8d1513a9dd40ab99a0fc1f6285b",
            "type_description": "Text",
            "total_votes": {
                "harmless": 0,
                "malicious": 0
            },
            "type_tag": "text",
            "names": [
                "github-recovery-codes.txt"
            ],
            "type_tags": [
                "text"
            ],
            "first_submission_date": 1754909413,
            "filecondis": {
                "dhash": "d494009614d48880",
                "raw_md5": "3ffdc66363bfd10e4c5f37cff0b34251"
            },
            "magic": "ASCII text, with CRLF line terminators"
        }
    }
}

SCAN_RESPONSE = {
    "data": {
        "type": "analysis",
        "id": "YTA5NWI4ZDE1MTNhOWRkNDBhYjk5YTBmYzFmNjI4NWI6MTc1NTE0ODgwMQ==",
        "links": {
            "self": "https://www.virustotal.com/api/v3/analyses/YTA5NWI4ZDE1MTNhOWRkNDBhYjk5YTBmYzFmNjI4NWI6MTc1NTE0ODgwMQ=="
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

@pytest.fixture
def mock_file(tmp_path):
    file_path = tmp_path / "test_file.txt"
    file_path.write_text("Test content")
    return file_path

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
    assert result['error'] == "Bad request - invalid parameters"
    assert result['should_retry'] is False

@patch('requests.request')
def test_make_api_request_401_error(mock_request):
    mock_request.return_value = mock_error_response(401)
    result = make_api_request("GET", "test_endpoint")
    assert result['success'] is False
    assert result['error'] == "Unauthorized - invalid API key"
    assert result['should_retry'] is False

@patch('requests.request')
def test_make_api_request_429_error(mock_request):
    mock_request.return_value = mock_error_response(429)
    result = make_api_request("GET", "test_endpoint")
    assert result['success'] is False
    assert result['error'] == "Rate limit exceeded"
    assert result['should_retry'] is True

@patch('requests.request')
def test_make_api_request_500_error(mock_request):
    mock_request.return_value = mock_error_response(500)
    result = make_api_request("GET", "test_endpoint")
    assert result['success'] is False
    assert "Server error" in result['error']
    assert result['should_retry'] is True

@patch('requests.request')
def test_make_api_request_timeout(mock_request):
    mock_request.side_effect = Timeout()
    result = make_api_request("GET", "test_endpoint")
    assert result['success'] is False
    assert result['error'] == "Request timed out"
    assert result['should_retry'] is True

@patch('requests.request')
def test_make_api_request_connection_error(mock_request):
    mock_request.side_effect = ConnectionError()
    result = make_api_request("GET", "test_endpoint")
    assert result['success'] is False
    assert result['error'] == "Connection error - check your network"
    assert result['should_retry'] is True

@patch('requests.request')
def test_make_api_request_unexpected_error(mock_request):
    mock_request.side_effect = Exception("Unexpected error")
    result = make_api_request("GET", "test_endpoint")
    assert result['success'] is False
    assert "Unexpected error" in result['error']
    assert result['should_retry'] is False

# Test cases for get_upload_url
@patch('examples.file_and_url_scanning.public_scanning.scan_file.make_api_request')
def test_get_upload_url_success(mock_make_request):
    mock_make_request.return_value = {
        'success': True,
        'data': {'data': 'https://upload.url'}
    }
    result = get_upload_url()
    assert result['success'] is True
    assert 'https://upload.url' in result['data']['data']

# Test cases for upload_file
@patch('examples.file_and_url_scanning.public_scanning.scan_file.make_api_request')
def test_upload_file_success(mock_make_request, mock_file):
    mock_make_request.return_value = {
        'success': True,
        'data': ANALYSIS_RESPONSE
    }
    result = upload_file(str(mock_file))
    assert result['success'] is True
    assert result['data'] == ANALYSIS_RESPONSE

@patch('examples.file_and_url_scanning.public_scanning.scan_file.make_api_request')
def test_upload_file_large_success(mock_make_request, mock_file):
    mock_make_request.return_value = {
        'success': True,
        'data': ANALYSIS_RESPONSE
    }
    result = upload_file(str(mock_file), "https://upload.url")
    assert result['success'] is True

def test_upload_file_not_found():
    result = upload_file("nonexistent.txt")
    assert result['success'] is False
    assert "File not found" in result['error']

# Test cases for poll_analysis_status
@patch('examples.file_and_url_scanning.public_scanning.scan_file.make_api_request')
def test_poll_analysis_status_completed(mock_make_request):
    mock_make_request.return_value = {
        'success': True,
        'data': {
            'data': {
                'attributes': {
                    'status': 'completed'
                }
            },
            'meta': {
                'file_info': {
                    'sha256': 'test_hash'
                }
            }
        }
    }
    result = poll_analysis_status("test_id")
    assert result['success'] is True
    assert result['data']['data']['attributes']['status'] == 'completed'

@patch('examples.file_and_url_scanning.public_scanning.scan_file.make_api_request')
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
    result = poll_analysis_status("test_id")
    assert result['success'] is False
    assert "error" in result['error']

@patch('examples.file_and_url_scanning.public_scanning.scan_file.make_api_request')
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
    result = poll_analysis_status("test_id")
    assert result['success'] is False
    assert "Max polling attempts" in result['error']
    assert mock_sleep.call_count == MAX_POLLING_ATTEMPTS - 1

# Test cases for get_file_report
@patch('examples.file_and_url_scanning.public_scanning.scan_file.make_api_request')
def test_get_file_report_success(mock_make_request):
    mock_make_request.return_value = {
        'success': True,
        'data': REPORT_RESPONSE
    }
    result = get_file_report("test_hash")
    assert result['success'] is True
    assert result['data'] == REPORT_RESPONSE

# Test cases for scan_file_and_get_report
@patch('examples.file_and_url_scanning.public_scanning.scan_file.get_file_report')
@patch('examples.file_and_url_scanning.public_scanning.scan_file.poll_analysis_status')
@patch('examples.file_and_url_scanning.public_scanning.scan_file.upload_file')
@patch('examples.file_and_url_scanning.public_scanning.scan_file.get_upload_url')
def test_scan_file_and_get_report_success(mock_upload_url, mock_upload, mock_poll, mock_report, mock_file):
    # Setup mock responses
    mock_upload_url.return_value = {
        'success': True,
        'data': {'data': 'https://upload.url'}
    }
    mock_upload.return_value = {
        'success': True,
        'data': SCAN_RESPONSE
    }
    mock_poll.return_value = {
        'success': True,
        'data': {
            'data': {
                'attributes': {
                    'status': 'completed'
                }
            },
            'meta': {
                'file_info': {
                    'sha256': 'test_hash'
                }
            }
        }
    }
    mock_report.return_value = {
        'success': True,
        'data': REPORT_RESPONSE
    }
    
    result = scan_file_and_get_report(str(mock_file))
    assert result == REPORT_RESPONSE

@patch('examples.file_and_url_scanning.public_scanning.scan_file.upload_file')
def test_scan_file_and_get_report_upload_failure(mock_upload, mock_file):
    mock_upload.return_value = {
        'success': False,
        'error': 'Upload failed',
        'should_retry': False
    }
    result = scan_file_and_get_report(str(mock_file))
    assert result is None

def test_scan_file_and_get_report_file_not_found():
    result = scan_file_and_get_report("nonexistent.txt")
    assert result is None

def test_scan_file_and_get_report_empty_file(tmp_path):
    empty_file = tmp_path / "empty.txt"
    empty_file.touch()
    result = scan_file_and_get_report(str(empty_file))
    assert result is None

# Test cases for print_scan_report
def test_print_scan_report_valid(capsys):
    print_scan_report(REPORT_RESPONSE)
    captured = capsys.readouterr()
    assert "Scan Report" in captured.out
    assert "File SHA-256" in captured.out
    assert "Verdict" in captured.out
    assert "Full JSON Report" in captured.out

def test_print_scan_report_invalid(capsys):
    print_scan_report({})
    captured = capsys.readouterr()
    assert "Invalid or empty scan report" in captured.out

def test_print_scan_report_malicious(capsys):
    malicious_report = {
        'data': {
            'id': 'malicious_hash',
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

@patch('os.path.getsize')
@patch('examples.file_and_url_scanning.public_scanning.scan_file.get_upload_url')
@patch('examples.file_and_url_scanning.public_scanning.scan_file.upload_file')
@patch('examples.file_and_url_scanning.public_scanning.scan_file.poll_analysis_status')
@patch('examples.file_and_url_scanning.public_scanning.scan_file.get_file_report')
def test_large_file_handling(mock_report, mock_poll, mock_upload, mock_upload_url, mock_getsize, tmp_path):
    # Setup test file
    large_file = tmp_path / "large_file.txt"
    large_file.write_text("A" * (MAX_DIRECT_UPLOAD_SIZE + 1))  # Create a "large" file
    
    # Mock responses
    mock_getsize.return_value = MAX_DIRECT_UPLOAD_SIZE + 1
    mock_upload_url.return_value = {
        'success': True,
        'data': {'data': 'https://special.upload.url'}
    }
    mock_upload.return_value = {
        'success': True,
        'data': SCAN_RESPONSE
    }
    mock_poll.return_value = {
        'success': True,
        'data': {
            'data': {
                'attributes': {
                    'status': 'completed'
                }
            },
            'meta': {
                'file_info': {
                    'sha256': 'test_hash'
                }
            }
        }
    }
    mock_report.return_value = {
        'success': True,
        'data': REPORT_RESPONSE
    }
    
    # Execute the test
    result = scan_file_and_get_report(str(large_file))
    
    # Verify the large file handling
    mock_upload_url.assert_called_once()
    
    # Check upload_file was called with the special URL
    assert mock_upload.call_count == 1
    args, kwargs = mock_upload.call_args
    assert len(args) >= 2  # At least file_path and upload_url
    assert args[1] == 'https://special.upload.url'
    
    # Verify the full flow completed
    assert result == REPORT_RESPONSE
# Test retry logic for upload
@patch('examples.file_and_url_scanning.public_scanning.scan_file.upload_file')
def test_upload_retry_logic(mock_upload, mock_file):
    # First call fails with should_retry=True, second succeeds
    mock_upload.side_effect = [
        {'success': False, 'error': 'Temp error', 'should_retry': True},
        {'success': True, 'data': SCAN_RESPONSE}
    ]
    
    with patch('examples.file_and_url_scanning.public_scanning.scan_file.poll_analysis_status'):
        with patch('examples.file_and_url_scanning.public_scanning.scan_file.get_file_report'):
            result = scan_file_and_get_report(str(mock_file))
            assert result is not None
            assert mock_upload.call_count == 2