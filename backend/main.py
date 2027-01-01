"""Entry point: ``python -m backend.main`` (uvicorn serving backend.api.app:app)."""

from __future__ import annotations

import logging
import os

import uvicorn


def run() -> None:
    log_level = os.environ.get("SENTINEL_LOG_LEVEL", "INFO").upper()
    logging.basicConfig(
        level=log_level,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    # Silence noisy third-party loggers unless debug is requested.
    if log_level != "DEBUG":
        logging.getLogger("fontTools").setLevel(logging.WARNING)
        logging.getLogger("fontTools.subset").setLevel(logging.WARNING)
        logging.getLogger("uvicorn.access").setLevel(logging.WARNING)
        logging.getLogger("uvicorn.error").setLevel(logging.WARNING)

    host = os.environ.get("SENTINEL_HOST", "127.0.0.1")
    port = int(os.environ.get("SENTINEL_PORT", "8000"))
    uvicorn.run(
        "backend.api.app:app",
        host=host,
        port=port,
        log_level=log_level.lower(),
        access_log=(log_level == "DEBUG"),
    )


if __name__ == "__main__":
    run()
