"""Hello module with a simple greeting function."""

import logging

logger = logging.getLogger(__name__)


def greet(name: str) -> str:
    """Return a greeting message for the given name.

    Args:
        name: The name to greet.

    Returns:
        A greeting string.
    """
    logger.debug("Generating greeting for name=%s", name)
    return f"Hello, {name}!"
