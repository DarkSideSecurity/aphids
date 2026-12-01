import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import aphids  # noqa: E402
from aphids import resolve_endpoints  # noqa: E402


def test_defaults_are_our_own_domain():
    for agent, host in ((False, "continuity"), (True, "agents")):
        api, ws = resolve_endpoints(agent=agent, env={})
        assert api == "https://api.hive.darksidesecurity.io"
        assert ws == f"wss://ws.{host}.hive.darksidesecurity.io"


def test_no_misspelled_domain_anywhere_in_the_client():
    root = os.path.dirname(os.path.abspath(aphids.__file__))
    for name in ("aphids.py", "mcp_shim.py"):
        with open(os.path.join(root, name)) as f:
            assert "darksid" + "security" not in f.read()


def test_websocket_follows_the_api_deployment():
    api, ws = resolve_endpoints("https://api.hive-staging.darksidesecurity.io/", agent=True, env={})
    assert (api, ws) == ("https://api.hive-staging.darksidesecurity.io/".rstrip("/"), "wss://ws.agents.hive-staging.darksidesecurity.io")


def test_precedence_argument_then_environment():
    env = {"APHIDS_API_URL": "https://api.env.example", "APHIDS_WS_URL": "wss://ws.env.example"}
    assert resolve_endpoints(env=env) == ("https://api.env.example", "wss://ws.env.example")
    assert resolve_endpoints("https://api.arg.example", "wss://ws.arg.example", env=env) == ("https://api.arg.example", "wss://ws.arg.example")
