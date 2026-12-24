"""Allow running as python -m credactor ."""

import os
import sys

# "python -m" puts the current directory first on the path. It is often the
# repository to scan, so a json.py in it must not be imported.
try:
    _here = os.getcwd()
except OSError:
    # The directory was deleted. Python has then put nothing in front, and
    # main() reports it where it matters.
    _here = ''
if sys.path and sys.path[0] in ('', _here):
    del sys.path[0]

from .cli import main

if __name__ == '__main__':
    main()
