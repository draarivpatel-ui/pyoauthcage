"""Helpers for deterministic generated unittest matrices."""
from __future__ import annotations


def add_matrix_tests(cls, prefix, cases, runner):
    """Attach one independently counted unittest method per deterministic case."""
    for index, case in enumerate(cases):
        if not isinstance(case, tuple):
            case = (case,)
        name = "test_%s_%03d" % (prefix, index)

        def test_method(self, case=case, runner=runner):
            runner(self, *case)

        test_method.__name__ = name
        test_method.__qualname__ = cls.__name__ + "." + name
        setattr(cls, name, test_method)
    return cls
