"""Allow invoking the CLI via `python3 -m agent_os`."""

import sys

from agent_os.cli import main

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
