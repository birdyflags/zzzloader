"""Entry point for the auth server."""

from server.app import app
from config import Config

if __name__ == "__main__":
    app.run(host=Config.HOST, port=Config.PORT, debug=Config.DEBUG)
