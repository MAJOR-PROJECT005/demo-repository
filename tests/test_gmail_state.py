"""Tests for Gmail connection state and scan-result rendering."""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from modules import phishing


def test_disconnected_when_no_token():
    st = phishing.gmail_connection_state(None, None)
    assert st == {"connected": False, "expired": False}


def test_connected_when_token_and_no_expiry():
    st = phishing.gmail_connection_state("tok123", None)
    assert st["connected"] is True and st["expired"] is False


def test_expired_token_reports_expired():
    st = phishing.gmail_connection_state("tok123", time.time() - 100)
    assert st["connected"] is False and st["expired"] is True


def test_valid_expiry_reports_connected():
    st = phishing.gmail_connection_state("tok123", time.time() + 3600)
    assert st["connected"] is True and st["expired"] is False
