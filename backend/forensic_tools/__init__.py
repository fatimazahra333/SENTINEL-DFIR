"""Adapters around real forensic engines (TSK, Volatility 3, YARA, capa, FLOSS...).

Every adapter reports a missing engine explicitly by raising
:class:`ToolUnavailableError`; nothing in this package fabricates tool output.
"""
