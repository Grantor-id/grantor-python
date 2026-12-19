"""Every action a workflow runs is pinned to a commit (AUTH-596, supply-chain#4).

A tag or a branch is whatever its owner points it at next. The release
workflow holds the PyPI trusted-publishing identity, so a moved tag on any
action it runs would publish whatever that action chose to build. A full
40-character commit cannot be moved; the version stays as a comment so a
reader (and Dependabot) still sees which release it is.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

WORKFLOWS = sorted((Path(__file__).parents[2] / ".github" / "workflows").glob("*.y*ml"))
USES = re.compile(r"^\s*-?\s*uses:\s*(?P<ref>\S+)", re.MULTILINE)
PINNED = re.compile(r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$")


def test_there_are_workflows_to_check():
    """A glob that matched nothing would pass every test below."""
    assert WORKFLOWS


@pytest.mark.parametrize("workflow", WORKFLOWS, ids=lambda p: p.name)
def test_every_action_is_pinned_to_a_commit(workflow):
    refs = [m["ref"] for m in USES.finditer(workflow.read_text())]
    assert refs, f"{workflow.name} runs no action, so this test proves nothing about it"
    loose = [ref for ref in refs if not ref.startswith("./") and not PINNED.match(ref)]
    assert loose == [], f"{workflow.name} runs actions by a movable ref: {loose}"


@pytest.mark.parametrize("workflow", WORKFLOWS, ids=lambda p: p.name)
def test_setup_uv_installs_a_pinned_uv(workflow):
    """A pinned action that installs "the latest uv" still runs whatever uv
    shipped this morning, inside the job that builds what gets published."""
    lines = workflow.read_text().splitlines()
    for i, line in enumerate(lines):
        if "astral-sh/setup-uv@" not in line:
            continue
        step = []
        for following in lines[i + 1 :]:
            if following.lstrip().startswith("- ") or not following.strip():
                break
            step.append(following)
        assert any(re.match(r'\s+version:\s*"\d+\.\d+\.\d+"$', s) for s in step), (
            f"{workflow.name}:{i + 1} installs an unpinned uv"
        )


@pytest.mark.parametrize("workflow", WORKFLOWS, ids=lambda p: p.name)
def test_no_workflow_grants_the_publishing_identity_to_every_job(workflow):
    """`id-token: write` is the PyPI publishing identity. Granted at the top,
    every job (and every action in it) could mint it; only a publish job
    names it, under its own environment."""
    text = workflow.read_text()
    top = text.split("\njobs:", 1)[0]
    assert "id-token" not in top
    for job in re.split(r"\n  (?=[\w-]+:\n)", text.split("\njobs:", 1)[1]):
        if "id-token: write" in job:
            assert "environment: pypi-" in job and "gh-action-pypi-publish@" in job
