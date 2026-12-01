"""Analisi statica (pre-filtro deterministico): Slither + pattern regex."""
from .patterns import run_patterns
from .slither_runner import run_slither, slither_available

__all__ = ["run_slither", "slither_available", "run_patterns"]
