"""Spend cap, repeat-call detector and kill switch for an agent loop.

The kill switch is a file. An operator creates it, and the loop stops before the next call.
Run: python3 spend_guard.py
"""
import os
import tempfile

PRICE_PER_CALL_USD = 0.08  # made up so the budget has something to count, not a real price
LIMITS = {"max_turns": 12, "max_cost_usd": 0.50, "max_identical_calls": 3}


class Stop(Exception):
    pass


class Guard:
    def __init__(self, kill_file: str):
        self.kill_file, self.turns, self.cost, self.seen = kill_file, 0, 0.0, {}

    def before_call(self, tool: str, args: dict):
        if os.path.exists(self.kill_file):
            raise Stop("kill switch is set")
        if self.turns >= LIMITS["max_turns"]:
            raise Stop("turn cap reached")
        if self.cost + PRICE_PER_CALL_USD > LIMITS["max_cost_usd"]:
            raise Stop(f"spend cap reached at ${self.cost:.2f}")
        key = (tool, repr(sorted(args.items())))
        self.seen[key] = self.seen.get(key, 0) + 1
        if self.seen[key] > LIMITS["max_identical_calls"]:
            raise Stop(f"same call repeated {self.seen[key] - 1} times")
        self.turns += 1
        self.cost += PRICE_PER_CALL_USD


def runaway_agent(guard: Guard, vary: bool):
    i = 0
    while True:
        guard.before_call("search", {"q": f"retry {i}" if vary else "retry"})
        i += 1


if __name__ == "__main__":
    kill = os.path.join(tempfile.mkdtemp(), "STOP")
    for label, vary in (("same call in a loop", False), ("different calls, no end", True)):
        g = Guard(kill)
        try:
            runaway_agent(g, vary)
        except Stop as e:
            print(f"{label}: stopped after {g.turns} calls, ${g.cost:.2f}: {e}")
    g = Guard(kill)
    open(kill, "w").close()
    try:
        runaway_agent(g, True)
    except Stop as e:
        print(f"operator kill file: stopped after {g.turns} calls: {e}")
