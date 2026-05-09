"""GeoIP bullet tagging for operator-configured internal ISP keywords."""

from soc_agent.enrichment.aggregator import _geoip_bullet_and_hints, _parse_internal_isp_keywords


def test_parse_keywords_dedupes_and_splits() -> None:
    assert _parse_internal_isp_keywords("") == ()
    assert _parse_internal_isp_keywords("   ") == ()
    assert _parse_internal_isp_keywords("247, PT Foo | 247") == ("247", "pt foo")


def test_geoip_internal_tag_and_hint() -> None:
    data = {
        "status": "success",
        "country": "Indonesia",
        "city": "Jakarta",
        "isp": "PT Dua Empat Tujuh",
    }
    bullet, hints = _geoip_bullet_and_hints(
        data,
        internal_isp_keywords=("dua empat tujuh",),
    )
    assert bullet is not None
    assert "org-internal" in bullet
    assert hints and "SOC_GEOIP_INTERNAL_ISP" in hints[0]


def test_geoip_no_match_without_keywords() -> None:
    data = {
        "status": "success",
        "country": "Indonesia",
        "city": "Jakarta",
        "isp": "PT Dua Empat Tujuh",
    }
    bullet, hints = _geoip_bullet_and_hints(data, internal_isp_keywords=())
    assert bullet == "geoip: Indonesia Jakarta isp=PT Dua Empat Tujuh"
    assert hints == []
