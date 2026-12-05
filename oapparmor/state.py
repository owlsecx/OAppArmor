from .common import *  # noqa: F401,F403



_NO_COLOR: bool = bool(os.environ.get("NO_COLOR")) or not sys.stdout.isatty()
