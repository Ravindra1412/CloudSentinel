"""
Unit test for CloudSentinel network isolation guard.
"""

import socket
import pytest


def test_network_guard_blocks_unmocked_socket_connections():
    """Verify that unexpected raw socket connections are blocked by the test guard."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    with pytest.raises(RuntimeError, match="Unexpected network connection attempted during unit test"):
        sock.connect(("169.254.169.254", 80))
