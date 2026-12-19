"""Validation using the specification's bundled normative JSON Schemas."""
from functools import lru_cache
from importlib.resources import files

from jsonschema import Draft202012Validator

from .wire import json_loads, WireError


@lru_cache
def _validator(group, name):
    item = files("seshat").joinpath("schemas", group, "v1.0", name + ".schema.json")
    return Draft202012Validator(json_loads(item.read_bytes()), format_checker=Draft202012Validator.FORMAT_CHECKER)


def validate(group, name, body, check="schema"):
    error = next(_validator(group, name).iter_errors(body), None)
    if error is not None:
        path = ".".join(str(part) for part in error.absolute_path)
        raise WireError(check, f"{group}/{name}{f' at {path}' if path else ''}: {error.message}")
