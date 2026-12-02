"""Container entry point for an assigned port and private request paths."""

import os

import uvicorn


def get_port() -> int:
    port_text = os.environ.get("PORT", "8000")
    if not (1 <= len(port_text) <= 5 and port_text.isascii() and port_text.isdecimal()):
        raise ValueError("PORT must be an integer from 1 through 65535")
    port = int(port_text)
    if not 1 <= port <= 65_535:
        raise ValueError("PORT must be an integer from 1 through 65535")
    return port


def main() -> None:
    uvicorn.run("uvse_api.main:app", host="0.0.0.0", port=get_port(), access_log=False)


if __name__ == "__main__":
    main()
