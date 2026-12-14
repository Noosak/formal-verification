"""Minimal reference lease implementation anchored by examples/minimal-pass-bundle.json."""

from dataclasses import dataclass

MAX_GEN = 3


@dataclass
class TokenLease:
    owner: str | None = None
    gen: int = 0

    def acquire(self, actor: str) -> int:
        if self.owner is not None or self.gen >= MAX_GEN:
            raise RuntimeError("lease unavailable")
        self.gen += 1
        self.owner = actor
        return self.gen

    def force_reclaim(self) -> None:
        self.owner = None

    def release(self, actor: str, token_gen: int) -> bool:
        if self.owner != actor or self.gen != token_gen:
            return False
        self.owner = None
        return True
