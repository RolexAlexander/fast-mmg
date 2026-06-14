"""
Centralised logging configuration for the signed_server.

This module exposes a `get_logger(name: str)` function which will configure
and return a logger instance. It uses a rotating file handler to ensure
logs do not grow unbounded and also emits logs to stdout for container
visibility. The log level and log file path are read from environment
variables with sensible defaults.

Usage::

    from .logging_config import get_logger
    logger = get_logger(__name__)
    logger.info("Application started")

The logger will be configured the first time `get_logger` is called. Subsequent
calls return the same configured logger.
"""
import logging
import os
from logging.handlers import RotatingFileHandler
from typing import Optional


def get_logger(name: Optional[str] = None) -> logging.Logger:
    """Return a configured logger.

    Parameters
    ----------
    name: str, optional
        Name of the logger. If omitted, the root logger is returned.

    Returns
    -------
    logging.Logger
        A logger configured with console and rotating file handlers.
    """
    logger = logging.getLogger(name)
    if getattr(logger, "__configured", False):
        return logger

    # Determine log level from environment variable or default to INFO
    log_level_str = os.getenv("LOG_LEVEL", "INFO").upper()
    try:
        log_level = getattr(logging, log_level_str)
    except AttributeError:
        log_level = logging.INFO

    logger.setLevel(log_level)

    # Construct log format
    log_format = os.getenv(
        "LOG_FORMAT",
        "%(asctime)s %(levelname)-7s [%(name)s] %(message)s",
    )
    formatter = logging.Formatter(log_format)

    # File handler (rotating)
    log_dir = os.getenv("LOG_DIR", "/var/log/app")
    os.makedirs(log_dir, exist_ok=True)
    log_file = os.path.join(log_dir, "signed_server.log")
    file_handler = RotatingFileHandler(
        log_file, maxBytes=int(os.getenv("LOG_MAX_BYTES", "1048576")), backupCount=int(os.getenv("LOG_BACKUP_COUNT", "5"))
    )
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)

    # Console handler
    console_handler = logging.StreamHandler()
    console_handler.setFormatter(formatter)
    logger.addHandler(console_handler)

    logger.__configured = True  # type: ignore[attr-defined]
    return logger
