"""Example showing how to configure and use logging with the hello module."""

import logging

from hello import greet

# Configure logging — call basicConfig() once at the application entry point.
# Libraries (like hello) should only create loggers, never configure them.
logging.basicConfig(
    level=logging.DEBUG,
    format="%(asctime)s %(levelname)-8s %(name)s — %(message)s",
)

if __name__ == "__main__":
    print(greet("World"))
