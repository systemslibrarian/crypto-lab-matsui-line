"""Matsui's line: rank the 16 guesses for one nibble of the final subkey from known plaintexts.

Every game makes new subkeys for the lab's toy cipher and a new order of its 256 plaintexts.
Your program asks for known pairs (a plaintext and its ciphertext), at most 256 per game, and
returns all 16 values of the high nibble of the final subkey, the most likely value first.

    three-rounds   the cipher with three rounds, as in the first exhibit of the page
    four-rounds    the full cipher with four rounds

This file is a separate Python version of the game on the page. The cipher is a classroom toy with
an 8-bit block. It says nothing about the security of a real block cipher.
"""

import secrets
from collections import namedtuple

EXERCISES = ("three-rounds", "four-rounds")
ROUNDS = {"three-rounds": 3, "four-rounds": 4}
PAIR_BUDGET = 256  # the cipher has only 256 plaintexts, so this is the whole codebook
INFO_LIMIT = 8
CANDIDATES = 16
SBOX = (0xE, 0x4, 0xD, 0x1, 0x2, 0xF, 0xB, 0x8, 0x3, 0xA, 0x6, 0xC, 0x5, 0x9, 0x0, 0x7)  # Heys' S-box
WIRING = (7, 3, 6, 2, 5, 1, 4, 0)  # bit i of the state moves to bit WIRING[i]
TARGET = "the high nibble (bits 7 to 4) of the final subkey"

Result = namedtuple("Result", "won title detail record")


def substitute(state):
    """The S-box on both 4-bit halves of the state."""
    return SBOX[state >> 4] << 4 | SBOX[state & 15]


def wire(state):
    """Move every bit i to bit WIRING[i]."""
    moved = 0
    for bit in range(8):
        if state >> bit & 1:
            moved |= 1 << WIRING[bit]
    return moved


def encrypt(plaintext, round_keys):
    """The toy cipher. With R rounds it takes R + 1 subkeys, K1 to K(R+1), at list places 0 to R.

    Round r XORs Kr. The final subkey K(R+1) is XORed after the last round, as on the page.
    """
    rounds = len(round_keys) - 1
    state = plaintext
    for r in range(rounds):
        state = substitute(state ^ round_keys[r])
        if r < rounds - 1:
            state = wire(state)
    return state ^ round_keys[rounds]


def final_key_nibble(round_keys):
    """The value that your ranking must put first."""
    return round_keys[-1] >> 4


def deal_round_keys(rounds):
    """Independent random subkeys, one byte each. The page's exhibits make them from a 16-bit key instead."""
    return [secrets.randbelow(256) for _ in range(rounds + 1)]


def deal_order():
    """The 256 plaintexts in a new random order. Each one is handed out at most once."""
    order = list(range(256))
    secrets.SystemRandom().shuffle(order)
    return order


def is_whole(value, lowest, highest):
    """The page receives 5.0 as the number 5, so both accept it. True and False are not numbers."""
    return isinstance(value, (int, float)) and not isinstance(value, bool) and value == int(value) and lowest <= value <= highest


def read_count(arguments):
    """Check the argument of known_pairs. A wrong one ends the game as an error."""
    if len(arguments) != 1 or not is_whole(arguments[0], 1, PAIR_BUDGET):
        raise ValueError(f"Call oracle.known_pairs(count) with one whole number from 1 to {PAIR_BUDGET}: how many new pairs you want.")
    return int(arguments[0])


def read_answer(answer):
    """A wrong shape is an error that stops the run. It is never counted as a wrong answer."""
    if not isinstance(answer, (list, tuple)):
        raise TypeError(f"recover(oracle) must return a list of all {CANDIDATES} candidates 0 to 15, the most likely first. A single number, text and bytes are not accepted.")
    if len(answer) != CANDIDATES:
        raise ValueError(f"recover(oracle) must return all {CANDIDATES} candidates, but your list has {len(answer)} {'item' if len(answer) == 1 else 'items'}.")
    for position, item in enumerate(answer):
        if not is_whole(item, 0, CANDIDATES - 1):
            raise ValueError(f"The item at position {position} of your list is not a whole number from 0 to 15.")
    ranking = [int(item) for item in answer]
    seen = set()
    for item in ranking:
        if item in seen:
            raise ValueError(f"Your list has the candidate {item} more than once. Each number from 0 to 15 must appear exactly once.")
        seen.add(item)
    return ranking


def named(value):
    return f"{value} (hex {value:x})"


def judge(round_keys, ranking, used):
    """Only the first candidate counts. The place of the real nibble and the pairs used are reported."""
    rounds = len(round_keys) - 1
    nibble = final_key_nibble(round_keys)
    place = ranking.index(nibble) + 1
    record = {"rounds": rounds, "round_keys": list(round_keys), "final_key_nibble": nibble,
              "ranking": list(ranking), "place": place, "pairs_used": used}
    facts = f"The high nibble of the final subkey K{rounds + 1} was {named(nibble)}. You used {used} of {PAIR_BUDGET} known pairs."
    if ranking[0] == nibble:
        return Result(True, "Key nibble found: your first candidate was right", f"{facts} Your ranking put the real nibble first.", record)
    reason = "Check that your relation has a bias, and rank the guesses by how far the count of each guess is from half of your pairs, in either direction. With fewer pairs, a wrong guess comes out on top more often."
    if used == 0:
        reason = "Your program took no known pairs, so its ranking could only be a guess."
    elif rounds == 4 and used == PAIR_BUDGET:
        reason = "With four rounds the bias is much smaller, so even all 256 pairs often leave a wrong guess on top."
    return Result(False, f"The real key nibble was in place {place} of {CANDIDATES}",
                  f"{facts} Your first candidate was {named(ranking[0])}. {reason}", record)


class Game:
    """One fresh game. Your program receives this object as `oracle`."""

    def __init__(self, exercise, round_keys=None, order=None):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._rounds = ROUNDS[exercise]
        self._keys = list(round_keys) if round_keys is not None else deal_round_keys(self._rounds)
        self._order = list(order) if order is not None else deal_order()
        self._used = 0
        self._info_calls = 0

    def info(self, *arguments):
        """The public facts. The same values in every game of this exercise."""
        self._info_calls += 1
        if self._info_calls > INFO_LIMIT:
            raise RuntimeError(f"This game allows at most {INFO_LIMIT} calls to its public helper oracles.")
        if arguments and arguments not in (([],), ((),)):  # the page cannot tell info([]) from info()
            raise TypeError("Call oracle.info() with nothing between the parentheses.")
        return {
            "rounds": self._rounds,
            "block_bits": 8,
            "sbox": list(SBOX),
            "wiring": list(WIRING),
            "target": TARGET,
            "pair_budget": PAIR_BUDGET,
        }

    def known_pairs(self, *arguments):
        """known_pairs(count): `count` new [plaintext, ciphertext] pairs."""
        count = read_count(arguments)
        total = self._used + count
        if total > PAIR_BUDGET:
            raise RuntimeError(f"Over budget: this game allows {PAIR_BUDGET} queries in total, and this call to oracle.known_pairs with "
                               f"{count} {'input' if count == 1 else 'inputs'} brings your total to {total}. The game ends as an error, never a win.")
        plaintexts = self._order[self._used:total]
        self._used = total
        return [[plaintext, encrypt(plaintext, self._keys)] for plaintext in plaintexts]

    def finish(self, answer):
        return judge(self._keys, read_answer(answer), self._used)


def create_game(exercise):
    return Game(exercise)
