"""Security tests for strict URL validation, SSRF defense, and DNS rebinding checks."""

import pytest

from app.scanner.exceptions import BlockedTargetError, InvalidTargetURLError
from app.scanner.url_security import URLSecurityValidator


def _public_dns(hostname: str, _port: int) -> list[str]:
    return ["93.184.216.34"]


def test_valid_http_and_https_urls():
    validator = URLSecurityValidator(dns_resolver=_public_dns)

    res_https = validator.validate_url("HTTPS://Example.COM/privacy?utm=1#top")
    assert res_https.scheme == "https"
    assert res_https.hostname == "example.com"
    assert res_https.port == 443
    assert res_https.normalized_url == "https://example.com/privacy?utm=1"
    assert res_https.resolved_ips == ("93.184.216.34",)

    res_http = validator.validate_url("http://example.com")
    assert res_http.scheme == "http"
    assert res_http.port == 80
    assert res_http.normalized_url == "http://example.com/"


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "   ",
        "file:///etc/passwd",
        "ftp://example.com/file",
        "javascript:alert(1)",
        "data:text/html,<h1>hi</h1>",
        "ws://example.com/socket",
        "gopher://example.com:70/1",
        "https://user:secret@example.com/",
        "https://example.com\n/path",
    ],
)
def test_invalid_schemes_and_malformed_urls_rejected(bad_url: str):
    validator = URLSecurityValidator(dns_resolver=_public_dns)
    with pytest.raises(InvalidTargetURLError):
        validator.validate_url(bad_url)


@pytest.mark.parametrize(
    "localhost_url",
    [
        "http://localhost/",
        "https://localhost.",
        "http://api.localhost/",
        "http://localhost.localdomain/",
        "http://127.0.0.1/",
        "http://127.0.1.1/",
        "http://ip6-localhost/",
    ],
)
def test_localhost_and_loopback_rejected(localhost_url: str):
    validator = URLSecurityValidator(dns_resolver=_public_dns)
    with pytest.raises(BlockedTargetError):
        validator.validate_url(localhost_url)


@pytest.mark.parametrize(
    "private_url",
    [
        "http://10.0.0.1/",
        "http://172.16.0.5/",
        "http://192.168.1.10/",
        "http://100.64.0.1/",
        "http://169.254.169.254/latest/meta-data/",
        "http://0.0.0.0/",
        "http://224.0.0.1/",
    ],
)
def test_private_link_local_and_metadata_ips_rejected(private_url: str):
    validator = URLSecurityValidator(dns_resolver=_public_dns)
    with pytest.raises(BlockedTargetError):
        validator.validate_url(private_url)


@pytest.mark.parametrize(
    "ipv6_url",
    [
        "http://[::1]/",
        "http://[fe80::1]/",
        "http://[fc00::1]/",
        "http://[fd00:ec2::254]/latest/meta-data/",
        "http://[::ffff:127.0.0.1]/",
        "http://[::ffff:169.254.169.254]/",
    ],
)
def test_ipv6_and_ipv4_mapped_ipv6_rejected(ipv6_url: str):
    validator = URLSecurityValidator(dns_resolver=_public_dns)
    with pytest.raises(BlockedTargetError):
        validator.validate_url(ipv6_url)


@pytest.mark.parametrize(
    "internal_url",
    [
        "http://postgres/",
        "http://redis/",
        "http://metadata/",
        "http://metadata.google.internal/",
        "http://service.internal/",
        "http://printer.local/",
        "http://fileserver.lan/",
        "http://nas.home/",
    ],
)
def test_internal_hostnames_rejected(internal_url: str):
    validator = URLSecurityValidator(dns_resolver=_public_dns)
    with pytest.raises(BlockedTargetError):
        validator.validate_url(internal_url)


def test_disallowed_ports_rejected():
    validator = URLSecurityValidator(dns_resolver=_public_dns, allowed_ports=(80, 443))
    with pytest.raises(BlockedTargetError):
        validator.validate_url("http://example.com:5432/")


def test_dns_resolution_to_private_or_ipv6_local_rejected():
    def mixed_dns(_host: str, _port: int) -> list[str]:
        return ["93.184.216.34", "10.0.0.8"]

    validator = URLSecurityValidator(dns_resolver=mixed_dns)
    with pytest.raises(BlockedTargetError):
        validator.validate_url("https://rebind-test.example/")

    def ipv6_ula_dns(_host: str, _port: int) -> list[str]:
        return ["fd12:3456::1"]

    validator_v6 = URLSecurityValidator(dns_resolver=ipv6_ula_dns)
    with pytest.raises(BlockedTargetError):
        validator_v6.validate_url("https://v6-internal.example/")


def test_dns_rebinding_detected_on_revalidation():
    responses = iter([["93.184.216.34"], ["127.0.0.1"]])

    def rebinding_resolver(_host: str, _port: int) -> list[str]:
        return next(responses)

    validator = URLSecurityValidator(dns_resolver=rebinding_resolver)
    validated = validator.validate_url("https://rebinding.example/")
    assert validated.resolved_ips == ("93.184.216.34",)

    with pytest.raises(BlockedTargetError):
        validator.verify_no_dns_rebinding(validated)
