from ssc.classify import InputKind, classify, parse_package_spec, split_package_list


def test_classify():
    assert classify("CVE-2026-44431") is InputKind.CVE
    assert classify("cve-2026-1") is InputKind.CVE
    assert classify("https://example.com/x") is InputKind.URL
    assert classify("a,b,c") is InputKind.PACKAGE_LIST
    assert classify("urllib3 <2.7.0") is InputKind.PACKAGE
    assert classify("anything", "url") is InputKind.URL


def test_parse_package_spec():
    assert parse_package_spec("urllib3 <2.7.0") == ("urllib3", "<2.7.0")
    assert parse_package_spec("urllib3<2.7.0") == ("urllib3", "<2.7.0")
    assert parse_package_spec("urllib3>=1,<2") == ("urllib3", ">=1,<2")
    assert parse_package_spec("lodash@4.17.21") == ("lodash", "==4.17.21")
    assert parse_package_spec("@babel/core ^7") == ("@babel/core", "^7")
    assert parse_package_spec("left-pad") == ("left-pad", None)


def test_split_package_list():
    assert split_package_list("a, b ,c") == ["a", "b", "c"]
    assert split_package_list("solo") == ["solo"]
