import os
import socket

import dns.resolver
import pytest
from hypothesis import settings

settings.register_profile(
    "ci",
    max_examples=40,
    derandomize=True,
    deadline=None,
    database=None,
    print_blob=True,
)
settings.register_profile("local", max_examples=200, deadline=None, print_blob=True)
settings.load_profile(os.environ.get("HYPOTHESIS_PROFILE", "ci"))


@pytest.fixture(autouse=True)
def block_network(monkeypatch):
    def unexpected(*args, **kwargs):
        pytest.fail("Unexpected network call")

    monkeypatch.setattr(socket, "socket", unexpected)
    monkeypatch.setattr(socket, "getaddrinfo", unexpected)
    monkeypatch.setattr(socket, "gethostbyname", unexpected)
    monkeypatch.setattr(socket, "gethostbyname_ex", unexpected)
    monkeypatch.setattr(socket, "gethostbyaddr", unexpected)
    monkeypatch.setattr(socket, "getnameinfo", unexpected)
    monkeypatch.setattr(dns.resolver, "Resolver", unexpected)
