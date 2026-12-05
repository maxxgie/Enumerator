"""GUI data and execution layer for the React workstation.

The single user-facing GUI is the React SPA served by :mod:`scanner.gui_server`
(``python -m scanner.main gui``). This package holds the registry
(:mod:`scanner.gui.workspace`) and the shared module executor
(:mod:`scanner.gui.module_runner`) that both the API and any future surface use.
"""

from . import module_runner, workspace

__all__ = ["module_runner", "workspace"]