"""Knowledge base delle vulnerabilita (cataloghi per famiglia + loader)."""
from .loader import VulnEntry, catalog, entries_by_class, family_catalog, prompt_catalog

__all__ = ["VulnEntry", "catalog", "entries_by_class", "family_catalog", "prompt_catalog"]
