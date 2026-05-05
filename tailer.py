import os


class LogTailer:
    """Tails a log file in real time, yielding new lines as they appear."""

    def __init__(self, filepath: str):
        self.filepath = filepath
        self._position = 0

    def start(self):
        """Seek to the end of the file so we only read new lines."""
        if os.path.exists(self.filepath):
            with open(self.filepath) as f:
                f.seek(0, os.SEEK_END)
                self._position = f.tell()

    def read_new_lines(self) -> list[str]:
        """Read any new lines appended since the last check."""
        lines = []
        try:
            with open(self.filepath) as f:
                f.seek(self._position)
                new_content = f.read()
                if new_content:
                    lines = new_content.splitlines()
                self._position = f.tell()
        except FileNotFoundError:
            pass
        return lines
