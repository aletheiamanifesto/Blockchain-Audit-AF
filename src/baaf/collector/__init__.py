"""Collector: recupero del sorgente verificato e dello stato on-chain."""
from .sources import fetch_source, load_local

__all__ = ["fetch_source", "load_local"]
