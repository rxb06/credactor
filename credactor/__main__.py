"""Allow running as python -m credactor ."""

import os
import sys

# "python -m" puts the current directory first on the path. It is often the
# repository to scan, so a json.py in it must not be imported.
if sys.path and sys.path[0] in ('', os.getcwd()):
    del sys.path[0]

from .cli import main

if __name__ == '__main__':
    main()
