"""A small, dependency-free Dockerfile parser.

We deliberately avoid third-party Dockerfile libraries: this parser handles
line continuations, comments, parser directives, and multi-stage builds well
enough for static analysis, and never executes anything.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Instruction:
    """A single logical Dockerfile instruction (after joining continuations)."""

    cmd: str  # upper-cased instruction, e.g. "RUN"
    argument: str  # the full argument string
    line: int  # 1-based line where the instruction starts
    stage: str = ""  # name/index of the enclosing build stage


@dataclass
class Stage:
    """A build stage (everything between two ``FROM`` instructions)."""

    name: str
    base_image: str
    line: int
    instructions: list[Instruction] = field(default_factory=list)


@dataclass
class Dockerfile:
    """Parsed representation of a Dockerfile."""

    path: str
    instructions: list[Instruction] = field(default_factory=list)
    stages: list[Stage] = field(default_factory=list)

    def by_command(self, *cmds: str) -> list[Instruction]:
        wanted = {c.upper() for c in cmds}
        return [i for i in self.instructions if i.cmd in wanted]

    @property
    def final_stage(self) -> Stage | None:
        return self.stages[-1] if self.stages else None


_KNOWN_INSTRUCTIONS = {
    "FROM",
    "RUN",
    "CMD",
    "LABEL",
    "MAINTAINER",
    "EXPOSE",
    "ENV",
    "ADD",
    "COPY",
    "ENTRYPOINT",
    "VOLUME",
    "USER",
    "WORKDIR",
    "ARG",
    "ONBUILD",
    "STOPSIGNAL",
    "HEALTHCHECK",
    "SHELL",
}


def _logical_lines(text: str) -> list[tuple[int, str]]:
    """Join backslash line continuations into logical lines.

    Returns a list of ``(start_line_number, joined_text)`` tuples, skipping
    blank lines and comments.
    """
    lines = text.splitlines()
    result: list[tuple[int, str]] = []
    buffer: list[str] = []
    start_line = 0
    for idx, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if not buffer and (not stripped or stripped.startswith("#")):
            continue
        if not buffer:
            start_line = idx
        # Strip trailing comments only when not continuing (best-effort).
        content = raw
        if content.rstrip().endswith("\\"):
            buffer.append(content.rstrip()[:-1])
            continue
        buffer.append(content)
        joined = " ".join(part.strip() for part in buffer).strip()
        if joined:
            result.append((start_line, joined))
        buffer = []
    if buffer:
        joined = " ".join(part.strip() for part in buffer).strip()
        if joined:
            result.append((start_line, joined))
    return result


def parse_dockerfile(text: str, path: str = "Dockerfile") -> Dockerfile:
    """Parse Dockerfile ``text`` into a :class:`Dockerfile`."""
    dockerfile = Dockerfile(path=path)
    current_stage: Stage | None = None
    stage_counter = 0

    for line_no, logical in _logical_lines(text):
        parts = logical.split(None, 1)
        if not parts:
            continue
        cmd = parts[0].upper()
        argument = parts[1].strip() if len(parts) > 1 else ""
        if cmd not in _KNOWN_INSTRUCTIONS:
            # Unknown token (could be a parser directive lowercase); skip safely.
            continue

        if cmd == "FROM":
            stage_name, base_image = _parse_from(argument, stage_counter)
            current_stage = Stage(name=stage_name, base_image=base_image, line=line_no)
            dockerfile.stages.append(current_stage)
            stage_counter += 1

        stage_name = current_stage.name if current_stage else ""
        instruction = Instruction(
            cmd=cmd, argument=argument, line=line_no, stage=stage_name
        )
        dockerfile.instructions.append(instruction)
        if current_stage is not None:
            current_stage.instructions.append(instruction)

    return dockerfile


def _parse_from(argument: str, index: int) -> tuple[str, str]:
    """Extract ``(stage_name, base_image)`` from a FROM argument."""
    tokens = argument.split()
    base_image = tokens[0] if tokens else ""
    stage_name = str(index)
    # Look for "AS <name>".
    for i, tok in enumerate(tokens):
        if tok.upper() == "AS" and i + 1 < len(tokens):
            stage_name = tokens[i + 1]
            break
    return stage_name, base_image
