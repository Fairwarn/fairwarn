import socket

import dns.resolver
import pytest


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
