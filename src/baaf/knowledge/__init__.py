"""Knowledge base delle vulnerabilita (catalogo + loader)."""
from .loader import VulnEntry, catalog, entries_by_class, prompt_catalog

__all__ = ["VulnEntry", "catalog", "entries_by_class", "prompt_catalog"]
