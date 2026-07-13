import asyncio
import base64
import hashlib
import hmac
import io
import json
import logging
import uuid
from types import SimpleNamespace
from urllib.error import HTTPError

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from lineworks_platform.adapter import (
    LINEWORKS_AUTH_URL,
    LineWorksAccount,
    LineWorksAdapter,
    _account_from_extra,
    _extract_directives,
    register,
    validate_config,
    verify_signature,
)


class MockContext:
    def __init__(self):
        self.kwargs = None
        self.tools = []

    def register_platform(self, **kwargs):
        self.kwargs = kwargs

    def register_tool(self, **kwargs):
        self.tools.append(kwargs)


def test_verify_signature_accepts_valid_hmac():
    raw = b'{"type":"message"}'
    secret = "bot-secret"
    sig = base64.b64encode(hmac.new(secret.encode(), raw, hashlib.sha256).digest()).decode()
    assert verify_signature(raw, sig, secret) is True


def test_verify_signature_rejects_invalid_hmac():
    assert verify_signature(b"{}", "not-base64!!!", "secret") is False
    assert verify_signature(b"{}", None, "secret") is False
    assert verify_signature(b"{}", base64.b64encode(b"wrong").decode(), "secret") is False


def test_account_accepts_snake_and_camel_config(tmp_path, monkeypatch):
    monkeypatch.delenv("LINEWORKS_CLIENT_ID", raising=False)
    key = tmp_path / "key.pem"
    key.write_text("-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n")
    account = _account_from_extra(
        {
            "clientId": "cid",
            "clientSecret": "secret",
            "serviceAccount": "svc@example",
            "privateKeyFile": str(key),
            "botId": "bot",
            "botSecret": "botsecret",
            "allowFrom": [123, "u2"],
            "groupAllowFrom": "c1,c2",
        }
    )
    assert account.client_id == "cid"
    assert account.client_secret == "secret"
    assert account.service_account == "svc@example"
    assert account.bot_id == "bot"
    assert account.bot_secret == "botsecret"
    assert account.allow_from == ["123", "u2"]
    assert account.group_allow_from == ["c1", "c2"]
    assert account.has_credentials is True


def test_validate_config_requires_credentials(tmp_path):
    key = tmp_path / "key.pem"
    key.write_text("-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n")
    cfg = SimpleNamespace(
        extra={
            "client_id": "cid",
            "client_secret": "secret",
            "service_account": "svc@example",
            "private_key_file": str(key),
            "bot_id": "bot",
            "bot_secret": "botsecret",
        }
    )
    assert validate_config(cfg) is True
    assert validate_config(SimpleNamespace(extra={})) is False


def test_register_platform_contract():
    ctx = MockContext()
    register(ctx)
    assert ctx.kwargs is not None
    assert ctx.kwargs["name"] == "lineworks"
    assert ctx.kwargs["label"] == "LINE WORKS"
    assert callable(ctx.kwargs["adapter_factory"])
    assert callable(ctx.kwargs["check_fn"])
    adapter = ctx.kwargs["adapter_factory"](SimpleNamespace(extra={}, enabled=True))
    assert isinstance(adapter, LineWorksAdapter)
    assert adapter.name == "LINE WORKS"
    assert {tool["name"] for tool in ctx.tools} == {
        "lineworks_calendar",
        "lineworks_task",
        "lineworks_drive",
        "lineworks_channel",
        "lineworks_directory",
        "lineworks_persistent_menu",
    }
    assert all(tool["toolset"] == "lineworks" for tool in ctx.tools)


def test_auth_url_matches_npm_0_5_5():
    assert LINEWORKS_AUTH_URL == "https://auth.worksmobile.com/oauth2/v2.0/token"


def test_extract_directives_supports_npm_0_5_5_rich_messages():
    text = 'hello [[flex: Card ||| {"type":"bubble","body":{"type":"box"}}]] [[location: Taipei 101 | Xinyi | 25.033 | 121.565]] [[quick_replies: Yes, More > https://example.com, payload > data:x=1]]'
    residual, flex, locations, quick = _extract_directives(text)
    assert residual == "hello"
    assert flex == [{"type": "flex", "altText": "Card", "contents": {"type": "bubble", "body": {"type": "box"}}}]
    assert locations[0]["type"] == "location"
    assert locations[0]["latitude"] == 25.033
    assert quick["items"][0]["action"] == {"type": "message", "label": "Yes", "text": "Yes"}
    assert quick["items"][1]["action"]["type"] == "uri"
    assert quick["items"][2]["action"]["type"] == "postback"


def test_calendar_31_day_guard():
    from lineworks_platform.tools import _validate_31_days

    _validate_31_days("2026-05-01T00:00:00+09:00", "2026-05-31T00:00:00+09:00")
    with pytest.raises(ValueError):
        _validate_31_days("2026-05-01T00:00:00+09:00", "2026-06-02T00:00:00+09:00")


def test_task_and_drive_tools_are_disabled_pending_oauth():
    # Verified on a live tenant: Task/Drive reject service-account tokens with
    # 403 "Not allowed api". The handlers must fail fast with an explicit
    # error — and must NOT attempt any network call (no urlopen mocking here;
    # a real network attempt would blow up the test).
    import json

    from lineworks_platform.tools import handle_lineworks_drive, handle_lineworks_task

    for handler in (handle_lineworks_task, handle_lineworks_drive):
        result = json.loads(handler({"action": "list", "user_id": "u-1"}))
        assert "error" in result
        assert "per-user OAuth" in result["error"]


def test_lineworks_tool_schemas_expose_calendar_task_drive():
    from lineworks_platform.tools import LINEWORKS_TOOLS

    names = [name for name, _schema, _handler, _emoji in LINEWORKS_TOOLS]
    assert names == [
        "lineworks_calendar",
        "lineworks_task",
        "lineworks_drive",
        "lineworks_channel",
        "lineworks_directory",
        "lineworks_persistent_menu",
    ]
    schemas = {name: schema for name, schema, _handler, _emoji in LINEWORKS_TOOLS}
    assert "create" in schemas["lineworks_calendar"]["input_schema"]["properties"]["action"]["enum"]
    assert "complete" in schemas["lineworks_task"]["input_schema"]["properties"]["action"]["enum"]
    assert "upload" in schemas["lineworks_drive"]["input_schema"]["properties"]["action"]["enum"]
    assert schemas["lineworks_channel"]["input_schema"]["properties"]["action"]["enum"] == ["members", "info"]
    assert schemas["lineworks_directory"]["input_schema"]["properties"]["action"]["enum"] == ["list_users", "list_groups"]
    assert schemas["lineworks_persistent_menu"]["input_schema"]["properties"]["action"]["enum"] == ["get", "register", "delete"]


# --- helpers for the new service-account-only tool tests -------------------


def _generate_private_key_pem() -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return pem.decode()


_TEST_PRIVATE_KEY_PEM = _generate_private_key_pem()
_TOKEN_RESPONSE = json.dumps({"access_token": "tkn", "token_type": "Bearer", "expires_in": 3600}).encode()


def _make_tool_account(**overrides) -> LineWorksAccount:
    # Unique client_id per call so each test gets its own _TOKEN_CACHE entry
    # (tools._TOKEN_CACHE is module-level state — this avoids cross-test reuse
    # without needing a reset hook).
    defaults = dict(
        account_id="default",
        client_id=f"cid-{uuid.uuid4().hex}",
        client_secret="csecret",
        service_account="svc@example.com",
        private_key=_TEST_PRIVATE_KEY_PEM,
        bot_id="bot-1",
        bot_secret="botsecret",
    )
    defaults.update(overrides)
    return LineWorksAccount(**defaults)


class _FakeHttpResponse:
    def __init__(self, status: int, body: bytes):
        self.status = status
        self._body = body
        self.headers: dict[str, str] = {}

    def read(self) -> bytes:
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _mock_urlopen(monkeypatch, responses):
    """Queue (status, body_bytes) tuples; each `urlopen` call pops the next one.

    The first call is always the JWT-bearer token exchange against
    LINEWORKS_AUTH_URL; subsequent calls are the actual API request(s).
    """
    queue = list(responses)
    calls = []

    def fake_urlopen(req, timeout=60):
        calls.append(req)
        if not queue:
            raise AssertionError(f"unexpected extra HTTP call: {req.full_url}")
        status, body = queue.pop(0)
        if status >= 400:
            raise HTTPError(req.full_url, status, "error", {}, io.BytesIO(body))
        return _FakeHttpResponse(status, body)

    monkeypatch.setattr("lineworks_platform.tools.urlopen", fake_urlopen)
    return calls


# --- lineworks_channel -------------------------------------------------------


def test_lineworks_channel_members_happy_path_excludes_bot_id(monkeypatch):
    from lineworks_platform import tools

    account = _make_tool_account(bot_id="bot-1")
    monkeypatch.setattr(tools, "_account", lambda account_id=None: account)
    body = json.dumps({"members": ["u-1", "bot-1", "u-2"], "responseMetaData": {}}).encode()
    calls = _mock_urlopen(monkeypatch, [(200, _TOKEN_RESPONSE), (200, body)])

    result = json.loads(tools.handle_lineworks_channel({"action": "members", "channel_id": "room-9"}))

    assert result == {"members": ["u-1", "u-2"], "count": 2}
    api_call = calls[-1]
    assert api_call.full_url == "https://www.worksapis.com/v1.0/bots/bot-1/channels/room-9/members?count=100"


def test_lineworks_channel_members_multi_page_cursor(monkeypatch):
    from lineworks_platform import tools

    account = _make_tool_account(bot_id="bot-1")
    monkeypatch.setattr(tools, "_account", lambda account_id=None: account)
    page1 = json.dumps({"members": ["u-1", "u-2"], "responseMetaData": {"nextCursor": "cur-2"}}).encode()
    page2 = json.dumps({"members": ["u-3"], "responseMetaData": {}}).encode()
    calls = _mock_urlopen(monkeypatch, [(200, _TOKEN_RESPONSE), (200, page1), (200, page2)])

    result = json.loads(tools.handle_lineworks_channel({"action": "members", "channel_id": "room-9"}))

    assert result == {"members": ["u-1", "u-2", "u-3"], "count": 3}
    member_urls = [c.full_url for c in calls if "/members" in c.full_url]
    assert len(member_urls) == 2
    assert "cursor=cur-2" in member_urls[1]


def test_lineworks_channel_members_http_error_is_explicit_tool_error_not_empty(monkeypatch):
    from lineworks_platform import tools

    account = _make_tool_account(bot_id="bot-1")
    monkeypatch.setattr(tools, "_account", lambda account_id=None: account)
    _mock_urlopen(monkeypatch, [(200, _TOKEN_RESPONSE), (401, b"unauthorized")])

    result = json.loads(tools.handle_lineworks_channel({"action": "members", "channel_id": "room-9"}))

    assert "error" in result
    assert "members" not in result
    assert "401" in result["error"]


def test_lineworks_channel_info_happy_path(monkeypatch):
    from lineworks_platform import tools

    account = _make_tool_account(bot_id="bot-1")
    monkeypatch.setattr(tools, "_account", lambda account_id=None: account)
    body = json.dumps(
        {
            "domainId": 10000001,
            "channelId": "room-9",
            "title": "Example title",
            "channelType": {"type": "MULTI_USERS"},
        }
    ).encode()
    _mock_urlopen(monkeypatch, [(200, _TOKEN_RESPONSE), (200, body)])

    result = json.loads(tools.handle_lineworks_channel({"action": "info", "channel_id": "room-9"}))

    assert result == {
        "channel_id": "room-9",
        "title": "Example title",
        "channel_type": "MULTI_USERS",
        "org_unit_id": None,
        "group_id": None,
        "domain_id": 10000001,
    }


# --- lineworks_directory ------------------------------------------------------


def test_lineworks_directory_list_users_happy_path_derives_display_name(monkeypatch):
    from lineworks_platform import tools

    account = _make_tool_account()
    monkeypatch.setattr(tools, "_account", lambda account_id=None: account)
    # Verbatim shape from developers.worksmobile.com/jp/docs/user-list.
    body = json.dumps(
        {
            "users": [
                {
                    "domainId": 10000001,
                    "userId": "userf7da-f82c-4284-13e7-030f3b4c756x",
                    "email": "localpart@example.com",
                    "userName": {"lastName": "ワークス", "firstName": "太郎"},
                }
            ],
            "responseMetaData": {
                "nextCursor": "JlIBsfJogXpzDGY8OscZziqZpYqCAu3RbZbaFzBb1od6lWQtSdPUd2FIdCuaGgu8DA=="
            },
        }
    ).encode()
    page2 = json.dumps({"users": [], "responseMetaData": {}}).encode()
    calls = _mock_urlopen(monkeypatch, [(200, _TOKEN_RESPONSE), (200, body), (200, page2)])

    result = json.loads(tools.handle_lineworks_directory({"action": "list_users"}))

    assert result == {
        "users": [
            {
                "user_id": "userf7da-f82c-4284-13e7-030f3b4c756x",
                "email": "localpart@example.com",
                "display_name": "ワークス太郎",
            }
        ],
        "count": 1,
    }
    user_urls = [c.full_url for c in calls if c.full_url.startswith("https://www.worksapis.com/v1.0/users")]
    assert user_urls[0] == "https://www.worksapis.com/v1.0/users?count=100"
    assert "cursor=" in user_urls[1]


def test_lineworks_directory_list_groups_happy_path(monkeypatch):
    from lineworks_platform import tools

    account = _make_tool_account()
    monkeypatch.setattr(tools, "_account", lambda account_id=None: account)
    # Verbatim shape from developers.worksmobile.com/jp/docs/group-list.
    body = json.dumps(
        {
            "groups": [
                {
                    "domainId": 10000001,
                    "groupId": "group127-8545-4463-603b-04d550d23bf",
                    "groupName": "グループ1",
                    "visible": True,
                    "administrators": [
                        {"userExternalKey": "USER_EXT_01", "userId": "userf7da-f82c-4284-13e7-030f3b4c756x"}
                    ],
                    "members": [],
                }
            ],
            "responseMetaData": {},
        }
    ).encode()
    _mock_urlopen(monkeypatch, [(200, _TOKEN_RESPONSE), (200, body)])

    result = json.loads(tools.handle_lineworks_directory({"action": "list_groups"}))

    assert result == {
        "groups": [{"group_id": "group127-8545-4463-603b-04d550d23bf", "group_name": "グループ1"}],
        "count": 1,
    }


def test_lineworks_directory_error_path_is_explicit_not_empty(monkeypatch):
    from lineworks_platform import tools

    account = _make_tool_account()
    monkeypatch.setattr(tools, "_account", lambda account_id=None: account)
    _mock_urlopen(monkeypatch, [(200, _TOKEN_RESPONSE), (403, b"forbidden")])

    users_result = json.loads(tools.handle_lineworks_directory({"action": "list_users"}))
    assert "error" in users_result
    assert "users" not in users_result

    account2 = _make_tool_account()
    monkeypatch.setattr(tools, "_account", lambda account_id=None: account2)
    _mock_urlopen(monkeypatch, [(200, _TOKEN_RESPONSE), (403, b"forbidden")])

    groups_result = json.loads(tools.handle_lineworks_directory({"action": "list_groups"}))
    assert "error" in groups_result
    assert "groups" not in groups_result


# --- lineworks_persistent_menu ------------------------------------------------


def test_lineworks_persistent_menu_register(monkeypatch):
    from lineworks_platform import tools

    account = _make_tool_account(bot_id="bot-1")
    monkeypatch.setattr(tools, "_account", lambda account_id=None: account)
    body = json.dumps({"content": {"actions": [{"type": "message", "label": "Hi"}]}}).encode()
    calls = _mock_urlopen(monkeypatch, [(200, _TOKEN_RESPONSE), (201, body)])

    result = json.loads(
        tools.handle_lineworks_persistent_menu(
            {
                "action": "register",
                "actions": [{"type": "message", "label": "Hi", "text": "hi", "postback": "hi"}],
            }
        )
    )

    assert result == {"content": {"actions": [{"type": "message", "label": "Hi"}]}}
    api_call = calls[-1]
    assert api_call.get_method() == "POST"
    assert api_call.full_url == "https://www.worksapis.com/v1.0/bots/bot-1/persistentmenu"
    assert json.loads(api_call.data) == {"content": {"actions": [{"type": "message", "label": "Hi", "text": "hi", "postback": "hi"}]}}


def test_lineworks_persistent_menu_get(monkeypatch):
    from lineworks_platform import tools

    account = _make_tool_account(bot_id="bot-1")
    monkeypatch.setattr(tools, "_account", lambda account_id=None: account)
    body = json.dumps(
        {"content": {"actions": [{"type": "uri", "label": "Example Homepage", "uri": "https://example.com"}]}}
    ).encode()
    _mock_urlopen(monkeypatch, [(200, _TOKEN_RESPONSE), (200, body)])

    result = json.loads(tools.handle_lineworks_persistent_menu({"action": "get"}))

    assert result == {"actions": [{"type": "uri", "label": "Example Homepage", "uri": "https://example.com"}]}


def test_lineworks_persistent_menu_delete(monkeypatch):
    from lineworks_platform import tools

    account = _make_tool_account(bot_id="bot-1")
    monkeypatch.setattr(tools, "_account", lambda account_id=None: account)
    calls = _mock_urlopen(monkeypatch, [(200, _TOKEN_RESPONSE), (204, b"")])

    result = json.loads(tools.handle_lineworks_persistent_menu({"action": "delete"}))

    assert result == {"success": True}
    api_call = calls[-1]
    assert api_call.get_method() == "DELETE"


# --- adapter webhook events: joined/left/begin/end ---------------------------


def test_handle_payload_logs_member_and_talk_lifecycle_events():
    account = LineWorksAccount(account_id="default", bot_id="bot-1")
    adapter = LineWorksAdapter(SimpleNamespace(extra={}, enabled=True))

    # Verbatim payload shapes from developers.worksmobile.com/jp/docs/bot-callback-joined,
    # .../bot-callback-begin, .../bot-callback-end.
    joined_payload = {
        "type": "joined",
        "source": {"channelId": "c-1", "domainId": 400},
        "members": ["u-1", "u-2"],
    }
    left_payload = {
        "type": "left",
        "source": {"channelId": "c-1"},
        "members": ["u-1"],
    }
    begin_payload = {
        "type": "begin",
        "source": {
            "userId": "user0001-e3e9-4063-1d22-04978003f354",
            "channelId": "12345",
            "domainId": 40029600,
        },
        "issuedTime": "2022-01-04T05:16:05Z",
    }
    end_payload = {
        "type": "end",
        "source": {
            "userId": "user0001-e3e9-4063-1d22-04978003f354",
            "channelId": "12345",
            "domainId": 40029600,
        },
        "issuedTime": "2022-01-04T05:16:05.716Z",
    }

    logger = logging.getLogger("lineworks_platform.adapter")
    records: list[logging.LogRecord] = []

    class _Collector(logging.Handler):
        def emit(self, record):
            records.append(record)

    handler = _Collector()
    logger.addHandler(handler)
    previous_level = logger.level
    logger.setLevel(logging.INFO)
    try:
        for payload in (joined_payload, left_payload, begin_payload, end_payload):
            asyncio.run(adapter._handle_payload(account, payload))
    finally:
        logger.removeHandler(handler)
        logger.setLevel(previous_level)

    messages = [r.getMessage() for r in records]
    assert any("type=joined" in m and "channelId=c-1" in m and "'u-1'" in m and "'u-2'" in m for m in messages)
    assert any("type=left" in m and "channelId=c-1" in m and "'u-1'" in m for m in messages)
    assert any("type=begin" in m and "channelId=12345" in m and "members=None" in m for m in messages)
    assert any("type=end" in m and "channelId=12345" in m and "members=None" in m for m in messages)


def test_handle_payload_still_silently_drops_bot_join_leave_and_unknown_types():
    account = LineWorksAccount(account_id="default", bot_id="bot-1")
    adapter = LineWorksAdapter(SimpleNamespace(extra={}, enabled=True))

    logger = logging.getLogger("lineworks_platform.adapter")
    records: list[logging.LogRecord] = []

    class _Collector(logging.Handler):
        def emit(self, record):
            records.append(record)

    handler = _Collector()
    logger.addHandler(handler)
    previous_level = logger.level
    logger.setLevel(logging.INFO)
    try:
        # "join"/"leave" (the bot's own presence) and unrecognized types were
        # already silently dropped before this change and must stay that way.
        asyncio.run(adapter._handle_payload(account, {"type": "join", "source": {"channelId": "c-1"}}))
        asyncio.run(adapter._handle_payload(account, {"type": "leave", "source": {"channelId": "c-1"}}))
        asyncio.run(adapter._handle_payload(account, {"type": "somethingNew", "source": {"userId": "u-1"}}))
    finally:
        logger.removeHandler(handler)
        logger.setLevel(previous_level)

    assert records == []
