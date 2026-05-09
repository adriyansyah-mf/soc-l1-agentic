"""SearXNG optional page fetch helpers."""

from soc_agent.enrichment.searxng_pages import (
    searx_result_urls,
    url_fetch_allowed,
    _strip_html_to_text,
)


def test_strip_html():
    html = "<html><script>x</script><p>Hello <b>world</b></p></html>"
    assert _strip_html_to_text(html) == "Hello world"


def test_searx_urls_order():
    data = {
        "results": [
            {"url": "https://a.example/a"},
            {"url": "ftp://bad"},
            {"url": "https://b.example/b"},
        ],
    }
    assert searx_result_urls(data, max_urls=2) == [
        "https://a.example/a",
        "https://b.example/b",
    ]


def test_blocks_private_and_localhost():
    assert url_fetch_allowed("https://127.0.0.1/x") is False
    assert url_fetch_allowed("http://localhost/x") is False
    assert url_fetch_allowed("https://192.168.1.1/") is False
    assert url_fetch_allowed("https://example.com/path") is True
