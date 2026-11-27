import pytest

from app.core.endpoints import normalize_endpoint


@pytest.mark.parametrize(
    ("method", "url", "expected"),
    [
        ("GET", "http://juiceshop:3000", "GET /"),
        ("get", "http://juiceshop:3000/", "GET /"),
        ("POST", "http://juiceshop:3000/rest/user/login?x=1#frag", "POST /rest/user/login"),
        ("GET", "http://juiceshop:3000//api//Products/", "GET /api/Products"),  # case kept
        ("GET", "http://juiceshop:3000/a%20b/%2e%2e", "GET /a b/.."),
        ("", "http://juiceshop:3000/metrics", "GET /metrics"),
        ("GET", "/relative/path", "GET /relative/path"),
    ],
)
def test_normalize_endpoint(method, url, expected):
    assert normalize_endpoint(method, url) == expected
