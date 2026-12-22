import pytest

from aistrike_mcp import Settings
from aistrike_mcp.__main__ import main


def set_environment(monkeypatch: pytest.MonkeyPatch, **settings: str) -> None:
    for name in ("AISTRIKE_API_URL", "AISTRIKE_API_KEY", "AISTRIKE_TENANT"):
        monkeypatch.delenv(name, raising=False)
    for name, value in settings.items():
        monkeypatch.setenv(name, value)


@pytest.mark.parametrize(
    "settings", [{}, {"AISTRIKE_API_URL": "https://api.example.com"}, {"AISTRIKE_API_KEY": "secret-key"}]
)
def test_the_command_needs_a_url_and_an_api_key(settings: dict[str, str], monkeypatch: pytest.MonkeyPatch) -> None:
    set_environment(monkeypatch, **settings)

    with pytest.raises(SystemExit, match="Set AISTRIKE_API_URL and AISTRIKE_API_KEY"):
        main()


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


def test_the_settings_do_not_print_the_key() -> None:
    assert "secret-key" not in repr(Settings("https://api.example.com", "secret-key"))
