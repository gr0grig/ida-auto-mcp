"""Load a newer per-installation runtime without overwriting this package."""

from pathlib import Path

from ._release import installed

__version__ = "1.172"
BASE_VERSION = __version__
BASE_PACKAGE = Path(__file__).resolve().parent
__version__, _runtime = installed(BASE_PACKAGE, BASE_VERSION)
__path__ = [str(_runtime)]
