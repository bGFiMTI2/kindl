import json
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx
import pytest
from click.testing import CliRunner
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

import kindl.cli as cli_module
from kindl.auth import Account, AccountStore, DeviceCredentials, device_client_id, persona_value
from kindl.cli import cli
from kindl.client import AmazonDeviceClient
from kindl.regions import DEFAULT_REGION, REGIONS, get_region


@pytest.fixture(autouse=True)
def default_persona(monkeypatch):
    for variable in ("KINDL_PROFILE", "KINDL_REG", "KINDL_DEVICE_TYPE", "KINDL_SW"):
        monkeypatch.delenv(variable, raising=False)


def credentials(region: str = "us", private_key: str = "key") -> DeviceCredentials:
    return DeviceCredentials(
        serial="A" * 32,
        pid="B" * 8,
        device_type="A3VNNDO1I14V03",
        adp_token="token",
        private_key=private_key,
        directed_id="directed-A",
        region=region,
    )


def mocked_client(handler, **kwargs) -> AmazonDeviceClient:
    client = AmazonDeviceClient(**kwargs)
    client.http.close()
    client.http = httpx.Client(transport=httpx.MockTransport(handler))
    return client


def map_registration_response() -> httpx.Response:
    return httpx.Response(
        200,
        json={
            "response": {
                "success": {
                    "tokens": {
                        "mac_dms": {"adp_token": "synth-adp", "device_private_key": "synth-key"}
                    }
                }
            }
        },
    )


# Literal expectations for every non-default region. They are deliberately not
# derived from REGIONS, so that a wrong value there fails these tests.
EXPECTED = {
    "jp": {
        "site": "amazon.co.jp",
        "signin_host": "www.amazon.co.jp",
        "assoc_handle": "amzn_mazama_desktop_jp",
        "return_to": "https://www.amazon.co.jp/",
        "identity_host": "api.amazon.co.jp",
        "cookie_domain": ".amazon.co.jp",
    },
    "fr": {
        "site": "amazon.fr",
        "signin_host": "www.amazon.fr",
        "assoc_handle": "amzn_mazama_desktop_fr",
        "return_to": "https://www.amazon.fr/",
        "identity_host": "api.amazon.fr",
        "cookie_domain": ".amazon.fr",
    },
}
non_default_regions = pytest.mark.parametrize("code", list(EXPECTED))


def test_expected_table_covers_every_non_default_region():
    assert set(EXPECTED) == set(REGIONS) - {DEFAULT_REGION}


def test_get_region_defaults_to_us_and_rejects_unknown_codes():
    assert DEFAULT_REGION == "us"
    assert get_region() is REGIONS["us"]
    assert get_region("") is REGIONS["us"]
    assert get_region(" JP ") is REGIONS["jp"]
    with pytest.raises(ValueError, match="expected one of: fr, jp, us"):
        get_region("uk")


def test_us_login_url_is_unchanged():
    serial, challenge = "A" * 32, "C" * 43
    legacy_params = {
        "openid.oa2.client_id": f"device:{device_client_id(serial, persona_value('device_type'))}",
        "openid.claimed_id": "http://specs.openid.net/auth/2.0/identifier_select",
        "openid.ns.oa2": "http://www.amazon.com/ap/ext/oauth/2",
        "openid.ns": "http://specs.openid.net/auth/2.0",
        "openid.identity": "http://specs.openid.net/auth/2.0/identifier_select",
        "openid.mode": "checkid_setup",
        "openid.oa2.scope": "device_auth_access",
        "openid.oa2.response_type": "code",
        "openid.oa2.code_challenge": challenge,
        "openid.oa2.code_challenge_method": "S256",
        "openid.return_to": "https://www.amazon.com/",
        "openid.ns.pape": "http://specs.openid.net/extensions/pape/1.0",
        "openid.pape.max_auth_age": "0",
        "accountStatusPolicy": "P1",
        "pageId": "amzn_mazama_pc_aui",
        "openid.assoc_handle": "amzn_mazama_desktop_us",
        "disableLoginPrepopulate": "1",
        "language": "en_US",
    }
    expected = f"https://www.amazon.com/ap/signin?{urlencode(legacy_params)}"

    assert AmazonDeviceClient.login_url(serial, challenge) == expected
    assert AmazonDeviceClient.login_url(serial, challenge, region="us") == expected


@non_default_regions
def test_login_url_changes_only_site_handle_and_return_url(code):
    expected = EXPECTED[code]
    serial, challenge = "A" * 32, "C" * 43
    us = urlsplit(AmazonDeviceClient.login_url(serial, challenge))
    url = urlsplit(AmazonDeviceClient.login_url(serial, challenge, region=code))
    us_params, params = parse_qs(us.query), parse_qs(url.query)

    assert (url.scheme, url.netloc, url.path) == ("https", expected["signin_host"], "/ap/signin")
    assert params.pop("openid.assoc_handle") == [expected["assoc_handle"]]
    assert params.pop("openid.return_to") == [expected["return_to"]]
    del us_params["openid.assoc_handle"], us_params["openid.return_to"]
    # Everything else, including the OAuth namespace and page ID, is shared.
    assert params == us_params
    assert params["openid.ns.oa2"] == ["http://www.amazon.com/ap/ext/oauth/2"]


@non_default_regions
def test_map_registration_uses_regional_identity_service(code):
    expected = EXPECTED[code]
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if request.url.path == "/auth/token":
            return httpx.Response(200, json={"access_token": "synth-access"})
        if request.url.path == "/auth/register":
            return map_registration_response()
        return httpx.Response(500)

    client = mocked_client(handler, region=code)
    try:
        creds = client.register(
            f"{expected['return_to']}?openid.oa2.authorization_code=SYNTH_CODE",
            "synth-verifier",
            "1" * 32,
            "2" * 8,
        )
    finally:
        client.close()

    assert [str(request.url) for request in requests] == [
        f"https://{expected['identity_host']}/auth/token",
        f"https://{expected['identity_host']}/auth/register",
    ]
    assert {request.headers["x-amzn-identity-auth-domain"] for request in requests} == {
        expected["identity_host"]
    }
    assert json.loads(requests[0].content)["source_token"] == "SYNTH_CODE"
    assert json.loads(requests[1].content)["cookies"]["domain"] == expected["cookie_domain"]
    assert creds.region == code
    assert creds.adp_token == "synth-adp"


@non_default_regions
def test_legacy_registration_uses_regional_token_and_global_firs(monkeypatch, code):
    expected = EXPECTED[code]
    monkeypatch.setenv("KINDL_REG", "legacy")
    urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        urls.append(str(request.url))
        if request.url.path == "/auth/token":
            return httpx.Response(200, json={"access_token": "synth-access"})
        return httpx.Response(
            200,
            content=b"<response><device_private_key>synth-key</device_private_key>"
            b"<adp_token>synth-adp</adp_token></response>",
        )

    client = mocked_client(handler, region=code)
    try:
        creds = client.register(
            f"{expected['return_to']}?openid.oa2.authorization_code=SYNTH_CODE",
            "synth-verifier",
            "1" * 32,
            "2" * 8,
        )
    finally:
        client.close()

    assert urls == [
        f"https://{expected['identity_host']}/auth/token",
        "https://firs-ta-g7g.amazon.com/FirsProxy/registerDeviceWithToken",
    ]
    assert creds.region == code


def test_us_registration_records_us_region():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/auth/token":
            return httpx.Response(200, json={"access_token": "synth-access"})
        assert json.loads(request.content)["cookies"]["domain"] == ".amazon.com"
        return map_registration_response()

    client = mocked_client(handler)
    try:
        creds = client.register(
            "https://www.amazon.com/?openid.oa2.authorization_code=SYNTH_CODE",
            "synth-verifier",
            "1" * 32,
            "2" * 8,
        )
    finally:
        client.close()

    assert creds.region == "us"


@non_default_regions
def test_refresh_bearer_and_register_persona_use_regional_identity_service(code):
    expected = EXPECTED[code]
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if request.url.path == "/auth/token":
            return httpx.Response(200, json={"access_token": "synth-access"})
        return map_registration_response()

    client = mocked_client(handler, region=code)
    try:
        access_token = client.refresh_bearer("synth-refresh")
        creds = client.register_persona(access_token, "C" * 32, "D" * 8)
    finally:
        client.close()

    assert [str(request.url) for request in requests] == [
        f"https://{expected['identity_host']}/auth/token",
        f"https://{expected['identity_host']}/auth/register",
    ]
    assert {request.headers["x-amzn-identity-auth-domain"] for request in requests} == {
        expected["identity_host"]
    }
    assert creds.region == code


def test_client_region_follows_credentials_unless_overridden():
    assert AmazonDeviceClient().region.code == "us"
    assert AmazonDeviceClient(credentials("jp")).region.code == "jp"
    assert AmazonDeviceClient(credentials("jp"), region="us").region.code == "us"
    with pytest.raises(ValueError, match="Unknown region 'uk'"):
        AmazonDeviceClient(credentials("uk"))


@non_default_regions
def test_regional_accounts_use_the_shared_device_services(code):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ).decode()
    hosts: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        hosts.append((request.url.host, request.url.path))
        if request.url.path.endswith("/syncMetaData"):
            return httpx.Response(200, content=b"<response/>")
        if request.url.path.endswith("/getDeviceCredentials"):
            return httpx.Response(
                200,
                content=f"<response><device_private_key>{pem}</device_private_key>"
                "<adp_token>token</adp_token></response>".encode(),
            )
        return httpx.Response(200, json={"resources": []})

    client = mocked_client(handler, credentials=credentials(code, pem))
    try:
        client.library(limit=1)
        client.refresh_device_credentials()
        client.manifest("B000000000")
    finally:
        client.close()

    assert hosts == [
        ("todo-ta-g7g.amazon.com", "/FionaTodoListProxy/syncMetaData"),
        ("firs-ta-g7g.amazon.com", "/FirsProxy/getDeviceCredentials"),
        ("kindle-digital-delivery.amazon.com", "/delivery/manifest/kindle.ebook/B000000000"),
    ]


def test_configs_without_region_load_as_us_and_region_round_trips(tmp_path):
    legacy = tmp_path / "legacy.json"
    legacy.write_text(
        json.dumps(
            {
                "version": 1,
                "accounts": [
                    {
                        "name": "old",
                        "credentials": {
                            "serial": "A" * 32,
                            "device_type": "device",
                            "adp_token": "token",
                            "private_key": "key",
                        },
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    assert AccountStore.load(legacy).get("old").credentials.region == "us"

    config = tmp_path / "config.json"
    AccountStore([Account("jp-account", credentials("jp"))]).save(config)
    saved = json.loads(config.read_text(encoding="utf-8"))
    assert saved["accounts"][0]["credentials"]["region"] == "jp"
    assert AccountStore.load(config).get("jp-account").credentials.region == "jp"


@pytest.mark.parametrize(
    ("flag", "expected"), [("jp", "jp"), ("JP", "jp"), ("fr", "fr"), ("FR", "fr")]
)
def test_user_add_region_flag_reaches_sign_in_and_registration(
    monkeypatch, tmp_path, flag, expected
):
    site = EXPECTED[expected]["site"]
    return_to = EXPECTED[expected]["return_to"]
    config = tmp_path / "config.json"
    calls: dict[str, object] = {}

    class FakeClient:
        def __init__(self, *, region):
            calls["client_region"] = region

        @staticmethod
        def login_url(serial, challenge, *, language, region):
            calls["login_region"] = region
            return f"{return_to}ap/signin?openid.mode=checkid_setup"

        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

        def register(self, url, verifier, serial, pid):
            return credentials(calls["client_region"])

    monkeypatch.setattr(cli_module, "AmazonDeviceClient", FakeClient)
    result = CliRunner().invoke(
        cli,
        [
            "--config",
            str(config),
            "user",
            "add",
            f"personal-{expected}",
            "--region",
            flag,
            "--no-browser",
        ],
        input=f"{return_to}?openid.oa2.authorization_code=code\n",
    )

    assert result.exit_code == 0, result.output
    assert calls == {"login_region": expected, "client_region": expected}
    assert f"copy the complete {site} URL" in result.output
    assert AccountStore.load(config).get(f"personal-{expected}").credentials.region == expected


def test_user_add_rejects_unknown_region(tmp_path):
    result = CliRunner().invoke(
        cli,
        ["--config", str(tmp_path / "config.json"), "user", "add", "x", "--region", "uk"],
    )

    assert result.exit_code == 2
    assert "Invalid value for '--region'" in result.output


def test_user_clone_uses_source_account_region(monkeypatch, tmp_path):
    config = tmp_path / "config.json"
    source = credentials("jp")
    source.refresh_token = "synth-refresh"
    AccountStore([Account("personal-jp", source)]).save(config)
    regions: list[str] = []

    class FakeClient:
        def __init__(self, *, region):
            regions.append(region)

        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

        def refresh_bearer(self, refresh_token):
            return "synth-access"

        def register_persona(self, access_token, serial, pid):
            return DeviceCredentials(
                serial=serial,
                pid=pid,
                device_type="clone-device",
                adp_token="clone-adp",
                private_key="clone-key",
                region=regions[-1],
            )

    monkeypatch.setattr(cli_module, "AmazonDeviceClient", FakeClient)
    result = CliRunner().invoke(
        cli, ["--config", str(config), "user", "clone", "personal-jp", "--name", "ipad-jp"]
    )

    assert result.exit_code == 0, result.output
    assert regions == ["jp"]
    assert AccountStore.load(config).get("ipad-jp").credentials.region == "jp"


def test_user_list_shows_each_account_region(tmp_path):
    config = tmp_path / "config.json"
    us_credentials = credentials()
    us_credentials.serial = "U" * 32
    AccountStore(
        [Account("personal", us_credentials), Account("personal-jp", credentials("jp"))]
    ).save(config)

    result = CliRunner().invoke(cli, ["--config", str(config), "--fmt", "plain", "user", "list"])

    assert result.exit_code == 0, result.output
    lines = result.output.splitlines()
    assert lines[0].split() == ["Name", "Directed", "ID", "Device", "Serial", "Region"]
    assert lines[1].split()[0::3] == ["personal", "us"]
    assert lines[2].split()[0::3] == ["personal-jp", "jp"]
