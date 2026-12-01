"""NEXSHIELD — Integrated Flask Application Entry Point."""

from __future__ import annotations

import os
from dotenv import load_dotenv

from app import create_app

load_dotenv()

app = create_app()

if __name__ == "__main__":
    host = os.environ.get("NEXSHIELD_HOST", "127.0.0.1")
    port = int(os.environ.get("NEXSHIELD_PORT", "5000"))
    app.run(host=host, port=port, debug=app.config.get("DEBUG", False))
