"""Common bounded reads for local mounted credentials."""

import os
import stat


def private_read(path, maximum):
    """Credential files must be bounded private regular files."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_mode & 0o077
                or not 0 < info.st_size <= maximum
            ):
                raise ValueError("Invalid private credential file")
            data = handle.read(maximum + 1)
        if len(data) > maximum:
            raise ValueError("Invalid private credential file")
        return data
    except OSError:
        raise ValueError("Missing or unreadable private credential file") from None
