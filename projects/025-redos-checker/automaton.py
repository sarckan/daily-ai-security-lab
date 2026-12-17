"""Position automaton of a regex: one state per character matcher, edges count routes."""

from __future__ import annotations

import re
from collections import Counter, deque
from collections.abc import Callable, Hashable, Iterable, Iterator
from dataclasses import dataclass
from re import _constants as sre  # type: ignore[attr-defined]
from re import _parser  # type: ignore[attr-defined]

MAX_COPIES = 12  # x{m,n} is unrolled to at most this many copies
BUDGET = 400_000  # search steps per pattern before giving up
PREFERRED = "a0A -_.,/@:=\"'<x1"  # readable characters first in witness strings


class BudgetExceeded(Exception):
    """The automaton is too large to analyse within BUDGET steps."""


@dataclass
class Fragment:
    """Sub-automaton: entry and exit states and the empty match, each with its number of ways."""

    first: Counter[int]
    last: Counter[int]
    empty: int


def _times(states: Counter[int], factor: int) -> Counter[int]:
    return Counter({state: ways * factor for state, ways in states.items() if factor})


class Automaton:
    """Position automaton of a regex, built from the parse tree of the ``re`` module."""

    def __init__(self, pattern: str, flags: int = 0) -> None:
        tree = _parser.parse(pattern, flags)
        self.flags: int = tree.state.flags
        self.alphabet = self._alphabet(tree)
        self.masks: list[int] = [0]  # state 0 is the start; bit i = accepts alphabet[i]
        self.edges: list[Counter[int]] = [Counter()]
        self.steps = 0
        self._connect(Counter({0: 1}), self._sequence(tree, self.flags).first)
        self.component = self._components()

    @staticmethod
    def _alphabet(tree: object) -> list[str]:
        """ASCII, a few Unicode samples and the neighbours of every literal and range end."""
        chars = dict.fromkeys(PREFERRED + "".join(map(chr, range(128))) + "é日\u2003٣")
        todo = [tree]
        while todo:
            node = todo.pop()
            if isinstance(node, int) and not isinstance(node, sre._NamedIntConstant):
                chars.update(dict.fromkeys(chr(c) for c in (node - 1, node, node + 1) if 0 <= c < 0x110000))
            elif isinstance(node, (tuple, list, _parser.SubPattern)):
                todo.extend(node)
        return list(chars)

    # --- construction -------------------------------------------------------------------

    def _connect(self, sources: Counter[int], targets: Counter[int]) -> None:
        for s, ways_out in sources.items():
            for t, ways_in in targets.items():
                self.edges[s][t] += ways_out * ways_in

    def _state(self, mask: int) -> Fragment:
        self.masks.append(mask)
        self.edges.append(Counter())
        new = len(self.masks) - 1
        return Fragment(Counter({new: 1}), Counter({new: 1}), 0)

    def _sequence(self, items: Iterable, flags: int) -> Fragment:
        out = Fragment(Counter(), Counter(), 1)
        for op, arg in items:
            part = self._node(op, arg, flags)
            self._connect(out.last, part.first)
            out = Fragment(
                out.first + _times(part.first, out.empty),
                part.last + _times(out.last, part.empty),
                out.empty * part.empty,
            )
        return out

    def _node(self, op: object, arg: object, flags: int) -> Fragment:
        if op in (sre.LITERAL, sre.NOT_LITERAL, sre.ANY, sre.IN):
            return self._state(self._mask(op, arg, flags))
        if op is sre.SUBPATTERN:
            _, add, remove, body = arg
            return self._sequence(body, (flags | add) & ~remove)
        if op is sre.BRANCH:
            parts = [self._sequence(branch, flags) for branch in arg[1]]
            return Fragment(sum((p.first for p in parts), Counter()),
                            sum((p.last for p in parts), Counter()),
                            sum(p.empty for p in parts))
        if op in (sre.MAX_REPEAT, sre.MIN_REPEAT):
            return self._repeat(*arg, flags)
        if op in (sre.ATOMIC_GROUP, sre.POSSESSIVE_REPEAT):
            # Never backtracked into, so one opaque step is enough.
            body = arg[2] if op is sre.POSSESSIVE_REPEAT else arg
            saved = len(self.masks)
            inner = self._sequence(body, flags)
            mask = 0
            for state in inner.first:
                mask |= self.masks[state]
            del self.masks[saved:], self.edges[saved:]
            step = self._state(mask)
            step.empty = int(inner.empty > 0 or (op is sre.POSSESSIVE_REPEAT and arg[0] == 0))
            return step
        return Fragment(Counter(), Counter(), 1)  # anchors, lookarounds, backreferences

    def _repeat(self, low: int, high: int, body: Iterable, flags: int) -> Fragment:
        unbounded = high is sre.MAXREPEAT
        low = min(low, MAX_COPIES)
        copies = max(low, 1) if unbounded else min(high, MAX_COPIES)
        if copies == 0:
            return Fragment(Counter(), Counter(), 1)
        out = part = self._sequence(body, flags)
        last = part.last if low <= 1 else Counter()
        for index in range(2, copies + 1):
            following = self._sequence(body, flags)
            self._connect(part.last, following.first)
            part = following
            if index >= low:
                last = last + part.last
        if unbounded:
            self._connect(part.last, part.first)
        return Fragment(out.first, last, out.empty + (low == 0))

    def _mask(self, op: object, arg: object, flags: int) -> int:
        mask = 0
        for i, char in enumerate(self.alphabet):
            variants = {char, char.lower(), char.upper()} if flags & re.IGNORECASE else {char}
            if op is sre.ANY:
                hit = char != "\n" or bool(flags & re.DOTALL)
            elif op is sre.IN:
                negated = arg[0][0] is sre.NEGATE
                hit = negated != any(self._member(v, item, flags) for v in variants for item in arg)
            else:
                hit = (op is sre.NOT_LITERAL) != any(ord(v) == arg for v in variants if len(v) == 1)
            mask |= hit << i
        return mask

    @staticmethod
    def _member(char: str, item: tuple, flags: int) -> bool:
        op, arg = item
        if len(char) != 1 or op is sre.NEGATE:
            return False
        if op is sre.LITERAL:
            return ord(char) == arg
        if op is sre.RANGE:
            return arg[0] <= ord(char) <= arg[1]
        name = str(arg)  # CATEGORY_DIGIT, CATEGORY_NOT_WORD, ...
        escape = {"DIGIT": "d", "SPACE": "s", "WORD": "w"}[name.rsplit("_", 1)[1]]
        escape = escape.upper() if "_NOT_" in name else escape
        return re.match("\\" + escape, char, flags & re.ASCII) is not None

    # --- graph searches -----------------------------------------------------------------

    def _components(self) -> list[int]:
        """Loop id of every state; -1 for states that cannot return to themselves."""
        reach = []
        for state in range(len(self.edges)):
            seen: set[int] = set()
            todo = [state]
            while todo:
                fresh = [t for t in self.edges[todo.pop()] if t not in seen and self.masks[t]]
                seen.update(fresh)
                todo.extend(fresh)
            reach.append(seen)
        self.reach = reach
        return [min((t for t in r if s in reach[t]), default=-1) if s in r else -1
                for s, r in enumerate(reach)]

    def _word(self, start: Hashable, goal: Callable[[Hashable], bool],
              successors: Callable[[Hashable], Iterator[tuple[Hashable, int]]]) -> str | None:
        """Breadth-first search for the shortest non-empty word from start to a goal node."""
        parent: dict[Hashable, tuple[Hashable, int]] = {}
        queue = deque([start])
        while queue:
            node = queue.popleft()
            for target, mask in successors(node):
                self.steps += 1
                if self.steps > BUDGET:
                    raise BudgetExceeded
                if target in parent or not mask:
                    continue
                parent[target] = (node, mask)
                if goal(target):
                    word = ""
                    while True:
                        target, mask = parent[target]
                        word = self.alphabet[(mask & -mask).bit_length() - 1] + word
                        if target == start:
                            return word
                queue.append(target)
        return None

    def prefix(self, state: int) -> str | None:
        """Shortest word from the start to a state."""
        return self._word(0, lambda n: n == state, lambda n: ((t, self.masks[t]) for t in self.edges[n]))

    def exponential(self) -> Iterator[tuple[int, str]]:
        """Yield (state, pump) for loops that read the same pump in two ways."""
        # Within one loop all states are equivalent here, so checking one of them is enough.
        for q in sorted(set(self.component) - {-1}):

            def successors(node: tuple[int, int, bool]) -> Iterator[tuple[Hashable, int]]:
                a, b, split = node
                for x, ways in self.edges[a].items():
                    for y in self.edges[b]:
                        if self.component[x] == self.component[y] == q:
                            two_ways = split or x != y or (a == b and ways > 1)
                            yield (x, y, two_ways), self.masks[x] & self.masks[y]

            pump = self._word((q, q, False), lambda n: n == (q, q, True), successors)
            if pump:
                yield q, pump

    def polynomial(self) -> Iterator[tuple[int, str]]:
        """Yield (state, pump) where p loops, p reaches q and q loops on the same pump."""
        looping = [s for s, c in enumerate(self.component) if c != -1]
        for p in looping:
            for q in looping:
                if self.component[p] == self.component[q] or q not in self.reach[p]:
                    continue

                def successors(node: tuple[int, int, int]) -> Iterator[tuple[Hashable, int]]:
                    a, b, c = node
                    for x in self.edges[a]:
                        if self.component[x] != self.component[p]:
                            continue
                        for z in self.edges[c]:
                            shared = self.masks[x] & self.masks[z]
                            if shared and self.component[z] == self.component[q]:
                                for y in self.edges[b]:
                                    yield (x, y, z), shared & self.masks[y]

                pump = self._word((p, p, q), lambda n: n == (p, q, q), successors)
                if pump:
                    yield p, pump

    def count_paths(self, text: str) -> int:
        """Number of different ways the automaton can read the whole text."""
        ways = Counter({0: 1})
        for char in text:
            bit = 1 << self.alphabet.index(char)
            following: Counter[int] = Counter()
            for state, n in ways.items():
                for target, m in self.edges[state].items():
                    if self.masks[target] & bit:
                        following[target] += n * m
            ways = following
        return ways.total()
