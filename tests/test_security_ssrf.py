import pytest
from app.security.ssrf_guard import SSRFBlockedError, is_ip_blocked, resolve_and_validate


@pytest.mark.parametrize("ip", [
    "127.0.0.1", "10.0.0.1", "172.16.5.4", "192.168.1.10",
    "169.254.169.254", "::1", "fc00::1", "fe80::1",
])
def test_private_and_metadata_ips_are_blocked(ip: str):
    assert is_ip_blocked(ip) is True


@pytest.mark.parametrize("url", [
    "file:///etc/passwd",
    "http://localhost:8000/admin",
    "http://169.254.169.254/latest/meta-data/",
    "http://127.0.0.1/internal",
])
def test_ssrf_urls_raise_error(url: str):
    with pytest.raises(SSRFBlockedError):
        resolve_and_validate(url)
