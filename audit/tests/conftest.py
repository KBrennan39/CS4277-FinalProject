import threading

import pytest
from werkzeug.serving import make_server

from audit.tests.odd_app import create_app


@pytest.fixture
def odd_app():
    """Serve a fresh odd_app on a random localhost port; yield its base URL."""
    server = make_server("127.0.0.1", 0, create_app())
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{server.server_port}/"
    server.shutdown()
