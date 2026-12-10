"""Phantasma: deception middleware that detects and breaks autonomous AI pentest agents."""
from .core import Engine, LEVELS, beacon_js
from .asgi import PhantasmaASGI
from .wsgi import PhantasmaWSGI

__all__ = ["Engine", "PhantasmaASGI", "PhantasmaWSGI", "LEVELS", "beacon_js"]
__version__ = "0.1.0"
