"""Sample validators: three of them can be stalled by a short input."""

import re

USERNAME = re.compile(r"^(\w+\s?)+$")
SLUG = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
VERSION = re.compile(r"^\d+(\.\d+){0,3}$")
DOMAIN = re.compile(r"^([a-z0-9]+\.?)+[a-z]{2,}$", re.IGNORECASE)


def parse_header(line: str) -> re.Match[str] | None:
    return re.match(r"^(\w+):\s*(.*)\s*$", line)


def parse_header_fixed(line: str) -> re.Match[str] | None:
    return re.match(r"^(\w+):\s*(\S+(?:\s+\S+)*)$", line)
