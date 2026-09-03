import re

import click

_SIZE_UNITS = {
    "": 1,
    "b": 1,
    "k": 1000 / 8,  # kilobit
    "K": 1024,  # kilobyte
    "m": 1_000_000 / 8,  # megabit
    "M": 1024**2,  # megabyte
    "g": 1_000_000_000 / 8,  # gigabit
    "G": 1024**3,  # gigabyte
}

_SIZE_RE = re.compile(r"\s*(\d+(?:\.\d+)?)\s*([a-zA-Z]*)\s*")


class ByteSizeParamType(click.ParamType):
    name = "size"

    def convert(self, value, param, ctx):
        if isinstance(value, int):
            return value

        match = _SIZE_RE.fullmatch(value)
        if not match:
            self.fail(f"{value!r} is not a valid size (e.g. 500, 500K, 50M, 1G)", param, ctx)

        number, suffix = match.groups()
        if suffix not in _SIZE_UNITS:
            self.fail(
                f"unknown size suffix {suffix!r}. Use k/m/g for kilobit/megabit/gigabit, "
                "or K/M/G for kilobyte/megabyte/gigabyte.",
                param,
                ctx,
            )

        return int(float(number) * _SIZE_UNITS[suffix])


BYTE_SIZE = ByteSizeParamType()


def human_size(num_bytes: float) -> str:
    size = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024 or unit == "TB":
            if unit == "B":
                return f"{int(size)} {unit}"
            return f"{size:.1f} {unit}"
        size /= 1024
