import pytest
import json
from unittest.mock import patch, MagicMock
import requests
from datetime import datetime, timedelta, timezone
from examples.dtm.ingest_dtm_alerts_with_polling import make_api_request, list_dtm_alerts, parse_next_page_token, print_dtm_results, poll_dtm_alerts, BASE_URL

# Mock API response from api_output.json
MOCK_API_RESPONSE = {
    "alerts": [
        {
            "id": "d2e9sqjco5vu4if1ct70",
            "monitor_id": "d08auehgkipgjt1puc9g",
            "doc": {
                "__id": "47196b63-5031-4a50-b09d-22a76f46f7b1",
                "__type": "message",
                "body": "🐲😢😏🫨🫨🇲🇼🫢➿😑😨🫡\n\n😨😰🫡😬😟🤫😱😢\n\n✅ Top Direct SMM Panel Provider!\n\n✅ 5,000+ Services Across Various Social Media Platforms!\n\n✅ Best Prices in the Market!\n\n✅ 24/7 Customer Support\n\n- - - - - - - - - - - -\n\nWe provide services almost for all social medias! \nFacebook, YouTube, TikTok, Telegram, Twitter, Reddit, SoundCloud 59+ more...\n\n🫢➿😃🫨😨😑😬\n🫨😨😬😬😱🫨😏\n\nOur panel has most popular payment methods such as:\n\n💳 PayPal\n\n💰 CryptoCurrency\n\n💳 Credit Cards\n\n5 more..\n\n💲 Minimum Deposit: 1$\n\n🇲🇼😎😬🫢🫡🫨🇲🇼\n🇲🇼🫢➿😑😨🫡🇲🇼\n\n\nYou can easily buy a SMM Panel with all of our services in hours!\n\n✅Full access to admin panel\n✅All services will be automatically inserted & updated on your panel!\n✅Set your own prices by setting your desired % profit\n✅ Own your SMM Panel at a low cost!\n\nSTART EARNING MONEY TODAY!\n\n😏😨😥😕🫢😎😨😏\n\nOur prices are unbeatable since we are direct providers, here are few examples:\n\n🖼 Instagram Followers - 0.14$ per 1k\n\n🖼 Instagram Post Likes - 0.03$ per 1k\n\n🖼 TikTok Followers - 1.5$ per 1k\n\n🖼 TikTok Views - 0.0003$ per 1k\n\n🖼 TikTok Likes - 0.15$ per 1k\n\n4,999... more\n\n😥😨🫢😱😥😬😏\n\n🌐 Facebook Reports ▫️\n\n🖼 Telegram Group Reports ▫️\n\n🕊 Twitter Reports ▫️\n\n🟥 YouTube Reports ▫️\n\n🤖 Android / IOS Application Reports ▫️\n\n👋 Fiver Reports ▫️\n\n🌍 Personal/Developer Proxy (HTTP/SOCKS)\n\n🤖 Application Installs & Reviews\n\n📨 Mass DM for Discord, Telegram, Twitter, Instagram and more!\n\n⚠️ WE CAN NOT WAIT TO SEE YOU SUCCEED ⚠️\n\n\n💲 Start your own business NOW!\n\n🔗 https://smmzilla.org\n🔗 https://smmzilla.org\n🔗 https://smmzilla.org\n\n Prem, Instagram, Ad, Session, Growth, Hack, Advertising, Aged Tokens, Dm, Code, Snapchat, Adbot, Facebook, Marketing, Ads, Telegram-Premium, Panel, Source, Marketing, Aged Account, Crypto, Tg Adbot, Promotion, Fresh, Market, Logs, Advertising bot, Online, Gift Card, Telegram, Massive, Accounts, Coding, Smm, Adv, Hacking, Tg Prem, Offline, Advertise, Marketing Mass Giftcard, Bot, Tdata, Code, Advert, Advertising, Growth, Hack",
                "channel": {
                    "channel_id": "-1001354051262",
                    "channel_info": {
                        "description": "👨‍💻Methsauce👨‍💻"
                    },
                    "channel_url": "https://t.me/methsauce",
                    "invite_url": "https://t.me/methsauce",
                    "messenger": {
                        "id": "telegram",
                        "name": "Telegram"
                    },
                    "name": "methsauce"
                },
                "ingested": "2025-08-13T06:37:08Z",
                "message_id": "2086406193152",
                "messenger": {
                    "id": "telegram",
                    "name": "Telegram"
                },
                "sender": {
                    "identity": {
                        "first_name": "Yftf Ygg",
                        "name": "Yftf Ygg "
                    },
                    "telegram": {
                        "user_id": 8315819405
                    }
                },
                "source": "vanellope",
                "timestamp": "2025-08-13T06:37:05Z"
            },
            "label_matches": [],
            "doc_matches": [
                {
                    "match_path": "body",
                    "locations": [
                        {
                            "offsets": [562, 566],
                            "value": "full"
                        },
                        {
                            "offsets": [567, 573],
                            "value": "access"
                        }
                    ],
                    "match_field": "full access"
                }
            ],
            "tags": [],
            "created_at": "2025-08-13T14:15:41.786Z",
            "updated_at": "2025-08-13T14:15:45.818Z",
            "labels_url": "https://api.intelligence.mandiant.com/v4/dtm/docs/message/ad174e82-7a1d-4d4d-8a20-34a54f077f5b/labels",
            "topics_url": "https://api.intelligence.mandiant.com/v4/dtm/docs/message/ad174e82-7a1d-4d4d-8a20-34a54f077f5b/topics",
            "doc_url": "https://api.intelligence.mandiant.com/v4/dtm/docs/message/ad174e82-7a1d-4d4d-8a20-34a54f077f5b",
            "status": "new",
            "alert_type": "Message",
            "alert_summary": "Top Direct SMM Panel Provider 5,000 Services Across Various Social Media Platforms Best Prices in the Market 24 7 Customer Support We provide services almost for all social medias Facebook YouTube TikTok Telegram Twitter Reddit SoundCloud 59 more Our pane…",
            "title": "Found topic \"facebook\" posted by actor \"Yftf Ygg \" on Telegram channel \"methsauce\"",
            "email_sent_at": "",
            "indicator_mscore": 50,
            "severity": "low",
            "confidence": 0.2565609101122806,
            "aggregated_under_id": "d2c25trgk0gc73cc0ms0",
            "has_analysis": bool(False),
            "ai_doc_summary": "This message advertises a \"Top Direct SMM Panel Provider\" offering a wide range of social media services, including fake engagement metrics and potentially malicious services like application installs/reviews and mass DMs, all at extremely low prices. The advertised services and techniques present potential risks, including amplification of disinformation, account compromise via malicious applications, and circumvention of platform security measures.",
            "similarity_score": 0.9514825,
            "ignore": bool(False),
            "monitor_version": 1
        },
        {
            "id": "d2e9s1su9n23r7f74og0",
            "monitor_id": "d08auehgkipgjt1puc9g",
            "tags": [],
            "created_at": "2025-08-13T14:15:35.686Z",
            "updated_at": "2025-08-13T14:15:37.915Z",
            "labels_url": "https://api.intelligence.mandiant.com/v4/dtm/docs/message/268903fa-2220-4410-8df5-693d99bd971f/labels",
            "topics_url": "https://api.intelligence.mandiant.com/v4/dtm/docs/message/268903fa-2220-4410-8df5-693d99bd971f/topics",
            "doc_url": "https://api.intelligence.mandiant.com/v4/dtm/docs/message/268903fa-2220-4410-8df5-693d99bd971f",
            "status": "new",
            "alert_type": "Message",
            "alert_summary": "Top Direct SMM Panel Provider 5,000 Services Across Various Social Media Platforms Best Prices in the Market 24 7 Customer Support We provide services almost for all social medias Facebook YouTube TikTok Telegram Twitter Reddit SoundCloud 59 more Our pane…",
            "title": "Found topic \"facebook\" posted by actor \"Hsh Jjw\" on Telegram channel \"MoneyMakingMethodz\"",
            "email_sent_at": "",
            "indicator_mscore": 50,
            "severity": "low",
            "confidence": 0.2565609101122806,
            "aggregated_under_id": "d2c25trgk0gc73cc0ms0",
            "has_analysis": bool(False),
            "ai_doc_summary": "This message advertises an SMM (Social Media Marketing) panel service, providing options to artificially inflate metrics across various social media platforms, potentially indicating a source for fake engagement and influence operations. The service also offers methods to report accounts on social media platforms. It also offers methods to mass DM users on various platforms, and to distribute applications.",
            "similarity_score": 0.9438503,
            "ignore": bool(False),
            "monitor_version": 1
        }
    ]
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
    mock_response.headers = {"link": "<https://api.intelligence.mandiant.com/v4/dtm/alerts?page=2>; rel=\"next\""}
    mock_requests_get.return_value = mock_response

    params = {"size": 100, "since": "2025-08-01T00:00:00Z"}
    url = f"{BASE_URL}/dtm/alerts"
    result = make_api_request(url, params=params)

    assert result["success"] is True
    assert result["data"] == MOCK_API_RESPONSE
    assert result["error"] is None
    assert result["status_code"] == 200
    assert result["should_retry"] is bool(False)
    assert result["headers"] == mock_response.headers
    mock_requests_get.assert_called_once_with(
        url,
        headers={"x-apikey": "YOUR_API_KEY", "x-tool": "YOUR_PRODUCT_NAME"},
        params=params,
        timeout=60
    )

def test_make_api_request_400_bad_request(mock_requests_get):
    """Test API request with 400 Bad Request."""
    mock_response = MagicMock(status_code=400)
    mock_response.headers = {}
    mock_requests_get.return_value = mock_response

    params = {"size": "invalid"}
    url = f"{BASE_URL}/dtm/alerts"
    result = make_api_request(url, params=params)

    assert result["success"] is bool(False)
    assert result["error"] == "Bad request - invalid parameters"
    assert result["status_code"] == 400
    assert result["should_retry"] is bool(False)
    assert result["headers"] == {}

def test_make_api_request_401_unauthorized(mock_requests_get):
    """Test API request with 401 Unauthorized."""
    mock_response = MagicMock(status_code=401)
    mock_response.headers = {}
    mock_requests_get.return_value = mock_response

    params = {"size": 100}
    url = f"{BASE_URL}/dtm/alerts"
    result = make_api_request(url, params=params)

    assert result["success"] is bool(False)
    assert result["error"] == "Unauthorized - invalid API key"
    assert result["status_code"] == 401
    assert result["should_retry"] is bool(False)
    assert result["headers"] == {}

def test_make_api_request_403_forbidden(mock_requests_get):
    """Test API request with 403 Forbidden."""
    mock_response = MagicMock(status_code=403)
    mock_response.headers = {}
    mock_requests_get.return_value = mock_response

    params = {"size": 100}
    url = f"{BASE_URL}/dtm/alerts"
    result = make_api_request(url, params=params)

    assert result["success"] is bool(False)
    assert result["error"] == "Forbidden - insufficient permissions"
    assert result["status_code"] == 403
    assert result["should_retry"] is bool(False)
    assert result["headers"] == {}

def test_make_api_request_404_not_found(mock_requests_get):
    """Test API request with 404 Not Found."""
    mock_response = MagicMock(status_code=404)
    mock_response.headers = {}
    mock_requests_get.return_value = mock_response

    params = {"size": 100}
    url = f"{BASE_URL}/dtm/alerts"
    result = make_api_request(url, params=params)

    assert result["success"] is bool(False)
    assert result["error"] == "Endpoint not found"
    assert result["status_code"] == 404
    assert result["should_retry"] is bool(False)
    assert result["headers"] == {}

def test_make_api_request_429_rate_limit(mock_requests_get):
    """Test API request with 429 Rate Limit Exceeded."""
    mock_response = MagicMock(status_code=429)
    mock_response.headers = {}
    mock_requests_get.return_value = mock_response

    params = {"size": 100}
    url = f"{BASE_URL}/dtm/alerts"
    result = make_api_request(url, params=params)

    assert result["success"] is bool(False)
    assert result["error"] == "Rate limit exceeded"
    assert result["status_code"] == 429
    assert result["should_retry"] is True
    assert result["headers"] == {}

def test_make_api_request_500_server_error(mock_requests_get):
    """Test API request with 500 Server Error."""
    mock_response = MagicMock(status_code=500)
    mock_response.headers = {}
    mock_requests_get.return_value = mock_response

    params = {"size": 100}
    url = f"{BASE_URL}/dtm/alerts"
    result = make_api_request(url, params=params)

    assert result["success"] is bool(False)
    assert result["error"] == "Server error (HTTP 500)"
    assert result["status_code"] == 500
    assert result["should_retry"] is True
    assert result["headers"] == {}

def test_make_api_request_timeout(mock_requests_get):
    """Test API request with timeout."""
    mock_requests_get.side_effect = requests.exceptions.Timeout

    params = {"size": 100}
    url = f"{BASE_URL}/dtm/alerts"
    result = make_api_request(url, params=params)

    assert result["success"] is bool(False)
    assert result["error"] == "Request timed out"
    assert result["should_retry"] is True
    assert result["headers"] is None

def test_make_api_request_connection_error(mock_requests_get):
    """Test API request with connection error."""
    mock_requests_get.side_effect = requests.exceptions.ConnectionError

    params = {"size": 100}
    url = f"{BASE_URL}/dtm/alerts"
    result = make_api_request(url, params=params)

    assert result["success"] is bool(False)
    assert result["error"] == "Connection error - check your network"
    assert result["should_retry"] is True
    assert result["headers"] is None

def test_make_api_request_json_decode_error(mock_requests_get):
    """Test API request with JSON decode error."""
    mock_response = MagicMock(status_code=200)
    mock_response.json.side_effect = ValueError("Invalid JSON")
    mock_response.headers = {}
    mock_requests_get.return_value = mock_response

    params = {"size": 100}
    url = f"{BASE_URL}/dtm/alerts"
    result = make_api_request(url, params=params)

    assert result["success"] is bool(False)
    assert result["error"] == "Failed to parse JSON response: Invalid JSON"
    assert result["should_retry"] is bool(False)
    assert result["headers"] == {}

def test_make_api_request_unexpected_error(mock_requests_get):
    """Test API request with unexpected error."""
    mock_requests_get.side_effect = requests.exceptions.RequestException("Unexpected error")

    params = {"size": 100}
    url = f"{BASE_URL}/dtm/alerts"
    result = make_api_request(url, params=params)

    assert result["success"] is bool(False)
    assert result["error"] == "Request failed: Unexpected error"
    assert result["should_retry"] is bool(False)
    assert result["headers"] is None

def test_list_dtm_alerts_success(mock_requests_get):
    """Test successful DTM alerts fetch."""
    mock_response = MagicMock(status_code=200)
    mock_response.json.return_value = MOCK_API_RESPONSE
    mock_response.headers = {"link": "<https://api.intelligence.mandiant.com/v4/dtm/alerts?page=2>; rel=\"next\""}
    mock_requests_get.return_value = mock_response

    params = {"size": 100, "since": "2025-08-01T00:00:00Z", "page": "1"}
    result = list_dtm_alerts(params)

    assert result["success"] is True
    assert result["data"] == MOCK_API_RESPONSE
    assert result["error"] is None
    assert result["status_code"] == 200
    assert result["should_retry"] is bool(False)
    assert result["headers"] == mock_response.headers
    mock_requests_get.assert_called_once_with(
        f"{BASE_URL}/dtm/alerts",
        headers={"x-apikey": "YOUR_API_KEY", "x-tool": "YOUR_PRODUCT_NAME"},
        params=params,
        timeout=60
    )

def test_list_dtm_alerts_no_params(mock_requests_get):
    """Test DTM alerts fetch without params."""
    mock_response = MagicMock(status_code=200)
    mock_response.json.return_value = MOCK_API_RESPONSE
    mock_response.headers = {}
    mock_requests_get.return_value = mock_response

    result = list_dtm_alerts({})

    assert result["success"] is True
    assert result["data"] == MOCK_API_RESPONSE
    assert result["error"] is None
    assert result["status_code"] == 200
    assert result["should_retry"] is bool(False)
    assert result["headers"] == {}
    mock_requests_get.assert_called_once_with(
        f"{BASE_URL}/dtm/alerts",
        headers={"x-apikey": "YOUR_API_KEY", "x-tool": "YOUR_PRODUCT_NAME"},
        params={},
        timeout=60
    )

def test_list_dtm_alerts_failed(mock_requests_get):
    """Test failed DTM alerts fetch."""
    mock_response = MagicMock(status_code=429)
    mock_response.headers = {}
    mock_requests_get.return_value = mock_response

    params = {"size": 100}
    result = list_dtm_alerts(params)

    assert result["success"] is bool(False)
    assert result["error"] == "Rate limit exceeded"
    assert result["status_code"] == 429
    assert result["should_retry"] is True
    assert result["headers"] == {}

def test_parse_next_page_token_valid():
    """Test parsing valid next page token from headers."""
    headers = {"link": "<https://api.intelligence.mandiant.com/v4/dtm/alerts?page=2>; rel=\"next\", <https://api.intelligence.mandiant.com/v4/dtm/alerts?page=1>; rel=\"prev\""}
    result = parse_next_page_token(headers)
    assert result == "2"

def test_parse_next_page_token_no_link():
    """Test parsing when no link header is present."""
    headers = {}
    result = parse_next_page_token(headers)
    assert result is None

def test_parse_next_page_token_no_next():
    """Test parsing when link header exists but no 'rel=next'."""
    headers = {"link": "<https://api.intelligence.mandiant.com/v4/dtm/alerts?page=1>; rel=\"prev\""}
    result = parse_next_page_token(headers)
    assert result is None

def test_parse_next_page_token_no_page():
    """Test parsing when link header has 'rel=next' but no page parameter."""
    headers = {"link": "<https://api.intelligence.mandiant.com/v4/dtm/alerts>; rel=\"next\""}
    result = parse_next_page_token(headers)
    assert result is None

def test_print_dtm_results_success(capsys):
    """Test printing successful DTM results."""
    response = {
        "success": True,
        "data": MOCK_API_RESPONSE,
        "headers": {"link": "<https://api.intelligence.mandiant.com/v4/dtm/alerts?page=2>; rel=\"next\""}
    }
    result = print_dtm_results(response, max_display=3)
    captured = capsys.readouterr()

    assert result is True
    assert "Found 2 DTM alerts:" in captured.out
    assert '"title": "Found topic \\"facebook\\" posted by actor \\"Yftf Ygg \\" on Telegram channel \\"methsauce\\""' in captured.out
    assert '"title": "Found topic \\"facebook\\" posted by actor \\"Hsh Jjw\\" on Telegram channel \\"MoneyMakingMethodz\\""' in captured.out

def test_print_dtm_results_no_alerts(capsys):
    """Test printing DTM results with no alerts."""
    response = {"success": True, "data": {"alerts": []}, "headers": {}}
    result = print_dtm_results(response)
    captured = capsys.readouterr()

    assert result is True
    assert "No DTM alerts found matching the criteria." in captured.out

def test_print_dtm_results_failed_request(capsys):
    """Test printing failed DTM request."""
    response = {
        "success": bool(False),
        "error": "Rate limit exceeded",
        "should_retry": True,
        "headers": {}
    }
    result = print_dtm_results(response)
    captured = capsys.readouterr()

    assert result is bool(False)
    assert "Error fetching DTM alerts: Rate limit exceeded" in captured.out
    assert "Note: This request might succeed if retried later." in captured.out

def test_print_dtm_results_formatting_error(capsys):
    """Test printing with formatting error."""
    response = {"success": True, "data": None, "headers": {}}  # Invalid data structure
    result = print_dtm_results(response)
    captured = capsys.readouterr()

    assert result is bool(False)
    assert "Error formatting results:" in captured.out

def test_poll_dtm_alerts_success(mock_requests_get, mock_time_sleep, capsys):
    """Test polling DTM alerts with successful responses."""
    mock_response = MagicMock(status_code=200)
    mock_response.json.return_value = MOCK_API_RESPONSE
    mock_response.headers = {"link": "<https://api.intelligence.mandiant.com/v4/dtm/alerts?page=2>; rel=\"next\""}
    mock_requests_get.return_value = mock_response

    poll_dtm_alerts(polls=2, interval=5)
    captured = capsys.readouterr()

    assert "=== Poll 1/2 ===" in captured.out
    assert "=== Poll 2/2 ===" in captured.out
    assert "Found 2 DTM alerts:" in captured.out
    assert "Waiting 5 seconds before next poll..." in captured.out
    assert mock_requests_get.call_count == 2
    assert mock_time_sleep.call_count == 1
    mock_time_sleep.assert_called_with(5)
    assert mock_requests_get.call_args_list[0][1]["params"] == {
        "refs": bool(False),
        "size": 100,
        "order": "desc",
        "since": pytest.approx((datetime.now(timezone.utc) - timedelta(hours=5)).strftime("%Y-%m-%dT%H:%M:%SZ"), abs=60),
        "monitor_id": [],
        "status": [],
        "alert_type": [],
        "tags": [],
        "match_value": [],
        "severity": [],
        "mscore_gte": 0,
        "search": ""
    }
    assert mock_requests_get.call_args_list[1][1]["params"] == {"page": "2"}

def test_poll_dtm_alerts_with_retry(mock_requests_get, mock_time_sleep, capsys):
    """Test polling DTM alerts with retry on failed request."""
    mock_response_fail = MagicMock(status_code=429)
    mock_response_fail.headers = {}
    mock_response_success = MagicMock(status_code=200)
    mock_response_success.json.return_value = MOCK_API_RESPONSE
    mock_response_success.headers = {"link": "<https://api.intelligence.mandiant.com/v4/dtm/alerts?page=2>; rel=\"next\""}
    mock_requests_get.side_effect = [mock_response_fail, mock_response_success, mock_response_success]

    poll_dtm_alerts(polls=2, interval=5)
    captured = capsys.readouterr()

    assert "=== Poll 1/2 ===" in captured.out
    assert "Retrying failed request..." in captured.out
    assert "=== Poll 2/2 ===" in captured.out
    assert "Found 2 DTM alerts:" in captured.out
    assert "Waiting 5 seconds before next poll..." in captured.out
    assert mock_requests_get.call_count == 3
    assert mock_time_sleep.call_count == 1
    mock_time_sleep.assert_called_with(5)

def test_poll_dtm_alerts_no_alerts(mock_requests_get, mock_time_sleep, capsys):
    """Test polling DTM alerts with no alerts."""
    mock_response = MagicMock(status_code=200)
    mock_response.json.return_value = {"alerts": []}
    mock_response.headers = {}
    mock_requests_get.return_value = mock_response

    poll_dtm_alerts(polls=2, interval=5)
    captured = capsys.readouterr()

    assert "=== Poll 1/2 ===" in captured.out
    assert "=== Poll 2/2 ===" in captured.out
    assert "No DTM alerts found matching the criteria." in captured.out
    assert "Waiting 5 seconds before next poll..." in captured.out
    assert mock_requests_get.call_count == 2
    assert mock_time_sleep.call_count == 1

def test_poll_dtm_alerts_pagination(mock_requests_get, mock_time_sleep, capsys):
    """Test polling DTM alerts with pagination."""
    mock_response_1 = MagicMock(status_code=200)
    mock_response_1.json.return_value = MOCK_API_RESPONSE
    mock_response_1.headers = {"link": "<https://api.intelligence.mandiant.com/v4/dtm/alerts?page=2>; rel=\"next\""}
    mock_response_2 = MagicMock(status_code=200)
    mock_response_2.json.return_value = {"alerts": []}
    mock_response_2.headers = {}
    mock_requests_get.side_effect = [mock_response_1, mock_response_2]

    poll_dtm_alerts(polls=2, interval=5)
    captured = capsys.readouterr()

    assert "=== Poll 1/2 ===" in captured.out
    assert "Found 2 DTM alerts:" in captured.out
    assert "=== Poll 2/2 ===" in captured.out
    assert "No DTM alerts found matching the criteria." in captured.out
    assert mock_requests_get.call_args_list[0][1]["params"] == {
        "refs": bool(False),
        "size": 100,
        "order": "desc",
        "since": pytest.approx((datetime.now(timezone.utc) - timedelta(hours=5)).strftime("%Y-%m-%dT%H:%M:%SZ"), abs=60),
        "monitor_id": [],
        "status": [],
        "alert_type": [],
        "tags": [],
        "match_value": [],
        "severity": [],
        "mscore_gte": 0,
        "search": ""
    }
    assert mock_requests_get.call_args_list[1][1]["params"] == {"page": "2"}

def test_main(mock_requests_get, mock_time_sleep, capsys):
    """Test main function with polling."""
    mock_response = MagicMock(status_code=200)
    mock_response.json.return_value = MOCK_API_RESPONSE
    mock_response.headers = {"link": "<https://api.intelligence.mandiant.com/v4/dtm/alerts?page=2>; rel=\"next\""}
    mock_requests_get.return_value = mock_response

    from examples.dtm.ingest_dtm_alerts_with_polling import main
    main()

    captured = capsys.readouterr()
    assert "Starting DTM Alerts Polling..." in captured.out
    assert "=== Poll 1/3 ===" in captured.out
    assert "=== Poll 2/3 ===" in captured.out
    assert "=== Poll 3/3 ===" in captured.out
    assert "Found 2 DTM alerts:" in captured.out
    assert "Waiting 5 seconds before next poll..." in captured.out
    assert mock_requests_get.call_count == 3
    assert mock_time_sleep.call_count == 2

def test_main_with_retry(mock_requests_get, mock_time_sleep, capsys):
    """Test main function with retry on failed request."""
    mock_response_fail = MagicMock(status_code=429)
    mock_response_fail.headers = {}
    mock_response_success = MagicMock(status_code=200)
    mock_response_success.json.return_value = MOCK_API_RESPONSE
    mock_response_success.headers = {"link": "<https://api.intelligence.mandiant.com/v4/dtm/alerts?page=2>; rel=\"next\""}
    mock_requests_get.side_effect = [mock_response_fail, mock_response_success, mock_response_success, mock_response_success]

    from examples.dtm.ingest_dtm_alerts_with_polling import main
    main()

    captured = capsys.readouterr()
    assert "Starting DTM Alerts Polling..." in captured.out
    assert "Retrying failed request..." in captured.out
    assert "=== Poll 1/3 ===" in captured.out
    assert "=== Poll 2/3 ===" in captured.out
    assert "=== Poll 3/3 ===" in captured.out
    assert "Found 2 DTM alerts:" in captured.out
    assert mock_requests_get.call_count == 4
    assert mock_time_sleep.call_count == 2

def test_main_no_alerts(mock_requests_get, mock_time_sleep, capsys):
    """Test main function with no alerts."""
    mock_response = MagicMock(status_code=200)
    mock_response.json.return_value = {"alerts": []}
    mock_response.headers = {}
    mock_requests_get.return_value = mock_response

    from examples.dtm.ingest_dtm_alerts_with_polling import main
    main()

    captured = capsys.readouterr()
    assert "Starting DTM Alerts Polling..." in captured.out
    assert "=== Poll 1/3 ===" in captured.out
    assert "=== Poll 2/3 ===" in captured.out
    assert "=== Poll 3/3 ===" in captured.out
    assert "No DTM alerts found matching the criteria." in captured.out
    assert mock_requests_get.call_count == 3
    assert mock_time_sleep.call_count == 2