from ssc.models import Ecosystem
from ssc.versions import normalize_name, parse_purl, version_in_range


def test_pypi_range():
    assert version_in_range("2.6.3", ">=1.23,<2.7.0", Ecosystem.PYPI) is True
    assert version_in_range("2.7.0", ">=1.23,<2.7.0", Ecosystem.PYPI) is False
    assert version_in_range("1.22", ">=1.23,<2.7.0", Ecosystem.PYPI) is False


def test_unresolved_and_all_versions():
    assert version_in_range(None, ">=1.0", Ecosystem.PYPI) is None
    assert version_in_range("9", None, Ecosystem.NPM) is True
    assert version_in_range(None, None, Ecosystem.NPM) is True


def test_npm_caret_tilde():
    assert version_in_range("4.17.20", "^4.17.0", Ecosystem.NPM) is True
    assert version_in_range("5.0.0", "^4.17.0", Ecosystem.NPM) is False
    assert version_in_range("1.2.9", "~1.2.3", Ecosystem.NPM) is True
    assert version_in_range("1.3.0", "~1.2.3", Ecosystem.NPM) is False


def test_or_groups():
    assert version_in_range("1.5", ">=2.0 || <1.0", Ecosystem.NPM) is False
    assert version_in_range("0.9", ">=2.0 || <1.0", Ecosystem.NPM) is True


def test_invalid_version_is_none():
    assert version_in_range("main", ">=1.0", Ecosystem.GO) is None


def test_normalize_name():
    assert normalize_name("Flask_SQLAlchemy", Ecosystem.PYPI) == "flask-sqlalchemy"
    assert normalize_name("Lodash", Ecosystem.NPM) == "lodash"


def test_parse_purl():
    assert parse_purl("pkg:pypi/urllib3@2.6.3") == (Ecosystem.PYPI, "urllib3", "2.6.3")
    assert parse_purl("pkg:npm/%40babel/core@7.0.0") == (Ecosystem.NPM, "@babel/core", "7.0.0")
    assert parse_purl("pkg:pypi/urllib3") == (Ecosystem.PYPI, "urllib3", None)
    assert parse_purl("not-a-purl") is None
