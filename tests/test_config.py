import pytest

from aistrike_mcp import Login, Settings
from aistrike_mcp.__main__ import main


def set_environment(monkeypatch: pytest.MonkeyPatch, **settings: str) -> None:
    for name in (
        "AISTRIKE_API_URL",
        "AISTRIKE_USERNAME",
        "AISTRIKE_PASSWORD",
        "AISTRIKE_API_KEY",
        "AISTRIKE_TENANT",
    ):
        monkeypatch.delenv(name, raising=False)
    for name, value in settings.items():
        monkeypatch.setenv(name, value)


@pytest.mark.parametrize(
    "settings", [{}, {"AISTRIKE_API_URL": "https://api.example.com"}, {"AISTRIKE_API_KEY": "secret-key"}]
)
def test_the_command_needs_a_url_and_a_login_or_key(settings: dict[str, str], monkeypatch: pytest.MonkeyPatch) -> None:
    set_environment(monkeypatch, **settings)

    with pytest.raises(SystemExit, match="AISTRIKE_USERNAME and AISTRIKE_PASSWORD or AISTRIKE_API_KEY"):
        main()


@pytest.mark.parametrize("name", ["AISTRIKE_USERNAME", "AISTRIKE_PASSWORD"])
def test_the_command_rejects_half_a_login_even_with_a_key(name: str, monkeypatch: pytest.MonkeyPatch) -> None:
    settings = {"AISTRIKE_API_URL": "https://api.example.com", "AISTRIKE_API_KEY": "secret-key", name: "secret-half"}
    set_environment(monkeypatch, **settings)

    with pytest.raises(SystemExit, match="Set both AISTRIKE_USERNAME and AISTRIKE_PASSWORD") as error:
        main()
    assert "secret" not in str(error.value)


def test_the_environment_can_have_a_login_and_a_key() -> None:
    environment = {
        "AISTRIKE_API_URL": "https://api.example.com",
        "AISTRIKE_USERNAME": "ana",
        "AISTRIKE_PASSWORD": "secret password",
        "AISTRIKE_API_KEY": "",
    }
    login = Login("ana", "secret password")

    assert Settings.from_environment(environment) == Settings("https://api.example.com", login=login)
    environment["AISTRIKE_API_KEY"] = "secret-key"
    assert Settings.from_environment(environment) == Settings("https://api.example.com", "secret-key", login=login)


@pytest.mark.parametrize(
    ("setting", "value", "message"),
    [
        ("AISTRIKE_API_URL", "http://api.example.com", "must start with https://"),
        ("AISTRIKE_API_URL", "http://localhost.example.com", "must start with https://"),
        ("AISTRIKE_API_URL", "api.example.com", "must start with https://"),
        ("AISTRIKE_API_URL", "https://", "only https:// and a host name"),
        ("AISTRIKE_API_URL", "https://user:password@api.example.com", "only https:// and a host name"),
        ("AISTRIKE_API_URL", "https://api.example.com/path", "only https:// and a host name"),
        ("AISTRIKE_API_URL", "https://api.example.com?a=1", "only https:// and a host name"),
        ("AISTRIKE_API_URL", "https://host:port", "not valid"),
        ("AISTRIKE_API_KEY", "Bearer secret-key", "key alone"),
        ("AISTRIKE_API_KEY", '"secret-key"', "key alone"),
        ("AISTRIKE_API_KEY", "secret-key\r\nX-Other: 1", "key alone"),
        ("AISTRIKE_TENANT", " ", "printable ASCII"),
        # AiStrike would search every tenant of the user.
        ("AISTRIKE_TENANT", "All", "name of 1 tenant"),
        ("AISTRIKE_TENANT", " all ", "name of 1 tenant"),
        ("AISTRIKE_TENANT", "acme\r\nX-Other: 1", "printable ASCII"),
    ],
)
def test_the_command_rejects_unsafe_settings_without_printing_the_key(
    setting: str, value: str, message: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    valid = {"AISTRIKE_API_URL": "https://api.example.com", "AISTRIKE_API_KEY": "secret-key"}
    set_environment(monkeypatch, **{**valid, setting: value})

    with pytest.raises(SystemExit, match=message) as error:
        main()
    assert "secret-key" not in str(error.value)


@pytest.mark.parametrize("url", ["https://api.example.com", "https://api.example.com/", "http://localhost:8080"])
def test_valid_urls(url: str) -> None:
    Settings(url, "secret-key")


def test_the_settings_do_not_print_secrets() -> None:
    settings = Settings("https://api.example.com", "secret-key", login=Login("ana", "secret-password"))

    assert "secret" not in repr(settings)
