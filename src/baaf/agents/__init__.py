"""Agenti basati su LLM: triage delle ipotesi e generazione dei PoC."""
from .triage import triage
from .poc import generate_poc

__all__ = ["triage", "generate_poc"]
