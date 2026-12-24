"""Credactor — credential redactor for source code."""

TYPE_CHECKING = False
if TYPE_CHECKING:
    from .types import Finding

__version__ = '2.8.0'

__all__ = ['Finding', '__version__']


def __getattr__(name: str) -> object:
    # Not imported at the top: "python -m credactor" runs this file while the current
    # directory is still on the module path (see __main__.py).
    if name == 'Finding':
        from .types import Finding

        return Finding
    raise AttributeError(f'module {__name__!r} has no attribute {name!r}')
