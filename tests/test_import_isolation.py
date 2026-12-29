"""Tests that client-only imports don't pull in server-only modules.

The pympp[tempo] extra must work without the [server] extra installed.
Rather than blocking individual packages, we assert the real invariant:
client/method imports must never cause mpp.server to be loaded.
"""

import subprocess
import sys
import textwrap

import pytest

# Modules that a client-only install should be able to import.
CLIENT_MODULES = [
    "mpp",
    "mpp.client",
    "mpp.tempo",
    "mpp.client._httpx",
    "mpp.methods.tempo",
    "mpp.methods.tempo.client",
    "mpp.methods.tempo.intents",
    "mpp.identity",
    "mpp.extensions.identity.tempo.client",
]

# Modules that must NOT be loaded as a side-effect of the above imports.
# mpp.server pulls in python-dotenv, pydantic, starlette, etc.
SERVER_ONLY_MODULES = [
    "mpp.server",
    "mpp.server.mpp",
    "mpp.server.decorator",
    "mpp.server._defaults",
]


@pytest.mark.parametrize("client_module", CLIENT_MODULES)
def test_client_import_does_not_load_server(client_module: str) -> None:
    """Importing a client module must not transitively load mpp.server.*."""
    script = textwrap.dedent(f"""\
        import importlib, sys, json
        importlib.import_module("{client_module}")
        leaked = [m for m in {SERVER_ONLY_MODULES!r} if m in sys.modules]
        print(json.dumps(leaked))
    """)
    result = subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, f"Import of {client_module} crashed:\n{result.stderr.strip()}"
    import json

    leaked = json.loads(result.stdout.strip())
    assert leaked == [], f"Importing {client_module} pulled in server modules: {leaked}"


def test_star_import_does_not_load_server():
    subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys; from mpp import *; assert 'mpp.server' not in sys.modules",
        ],
        check=True,
    )


# Modules that must stay importable without loading the optional x402 module.
X402_FREE_MODULES = [
    "mpp",
    "mpp.client",
    "mpp.server",
    "mpp.server.compose",
    "mpp.methods.tempo",
    "mpp.methods.stripe",
    "mpp.extensions.mcp.client",
]


@pytest.mark.parametrize("module", X402_FREE_MODULES)
def test_import_does_not_load_x402(module: str) -> None:
    """Importing core and the Tempo and Stripe methods must not load mpp.x402."""
    script = textwrap.dedent(f"""\
        import importlib, sys
        importlib.import_module("{module}")
        leaked = sorted(m for m in sys.modules if m == "mpp.x402" or m.startswith("mpp.x402."))
        assert not leaked, leaked
    """)
    result = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr.strip()


def test_x402_loads_on_first_use() -> None:
    """The core seam imports mpp.x402 on first attribute access, not before."""
    script = textwrap.dedent("""\
        import sys
        from mpp import _x402

        assert "mpp.x402._header" not in sys.modules
        assert _x402.header.MAX_HEADER_SIZE > 0
        assert "mpp.x402._header" in sys.modules
        # The core markers are the very objects mpp.x402 re-exports.
        import mpp.x402

        assert mpp.x402.X402Challenge is _x402.X402Challenge
        assert mpp.x402.X402FormatError is _x402.X402FormatError
        assert mpp.x402.X402Input is _x402.X402Input
        assert mpp.x402.is_x402_credential is _x402.is_x402_credential
    """)
    result = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr.strip()


def test_missing_x402_module_names_the_extra() -> None:
    script = textwrap.dedent("""\
        import sys

        sys.modules["mpp.x402._header"] = None
        from mpp import _x402

        try:
            _x402.header.MAX_HEADER_SIZE
        except ImportError as error:
            assert "pympp[x402]" in str(error), str(error)
        else:
            raise AssertionError("expected ImportError")
    """)
    result = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr.strip()
