"""Tests for the hello module."""

from hello import greet


def test_greet():
    """Test the greet function returns expected greeting."""
    assert greet("World") == "Hello, World!"


def test_greet_with_name():
    """Test the greet function with a specific name."""
    assert greet("Alice") == "Hello, Alice!"
