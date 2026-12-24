"""Analyses and reports in a forked process (chapter 8.10).

A fork copies only the calling thread, so the threads that the core has started
in the parent don't exist in the child. `multiprocessing` forks by default on Linux
up to Python 3.13, and some web servers and job queues do it, too.
"""

from __future__ import annotations

import datetime
import multiprocessing
import sys
from collections.abc import Callable

import pytest

import webshop
from threatweaver import analyze

pytestmark = [
    pytest.mark.skipif(sys.platform != "linux", reason="forking is common on Linux"),
    # Python warns about every fork of a process with threads.
    pytest.mark.filterwarnings("ignore:.*fork.*:DeprecationWarning"),
]

TIMEOUT = 60
"""Seconds. A child that hangs would wait forever."""

DATE = datetime.date(2027, 1, 15)


def _text() -> str:
    return analyze(webshop.model, webshop.assessment).text()


def _report() -> bytes:
    return analyze(webshop.model, webshop.assessment).report(creation_date=DATE)


def _text_of_a_forked_child() -> str:
    return _in_a_fork(_text)


def _in_a_fork[T](call: Callable[[], T]) -> T:
    # Not a `Pool`: its workers can't have children of their own.
    context = multiprocessing.get_context("fork")
    receiver, sender = context.Pipe(duplex=False)
    child = context.Process(target=lambda: sender.send(call()))
    child.start()
    try:
        assert receiver.poll(TIMEOUT), "the child hangs"
        return receiver.recv()
    finally:
        child.kill()
        child.join()


@pytest.mark.parametrize(
    "call", [_text, _report, _text_of_a_forked_child], ids=lambda call: call.__name__
)
def test_a_forked_process_gives_the_same_result(call: Callable[[], object]) -> None:
    expected = call()  # the parent has started its threads
    assert _in_a_fork(call) == expected


def test_a_forked_process_can_analyze_several_times() -> None:
    expected = _text()
    assert _in_a_fork(lambda: [_text() for _ in range(3)]) == [expected] * 3


def test_a_forked_process_can_report_an_analysis_of_its_parent() -> None:
    analysis = analyze(webshop.model, webshop.assessment)
    expected = analysis.report(creation_date=DATE)
    assert _in_a_fork(lambda: analysis.report(creation_date=DATE)) == expected
