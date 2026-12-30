"""Packaging anchor for Zaynor's vendored deterministic engine.

The engine is executed from this directory as a subprocess. This marker makes
the complete runtime closure addressable in a built wheel without changing the
vendored engine's imports or source files.
"""
