"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "linear-key-ranking.json").read_text(encoding="utf-8"))
KEYS = FIXTURE["round_keys"]
ORDER = list(range(16))
SOLUTION_MASKS = {"three-rounds": (0b0000_1001, 0b1100), "four-rounds": (0b1000_1000, 0b0100)}
CONTROL = [("PLAIN_MASK = 0b0000_1001", "PLAIN_MASK = 0b0000_0001"), ("STATE_MASK = 0b1100 ", "STATE_MASK = 0b0001 ")]


def keys_for(exercise):
    return KEYS[: oracle.ROUNDS[exercise] + 1]


def fixed_game(exercise="three-rounds"):
    return oracle.Game(exercise, round_keys=keys_for(exercise), order=range(256))


def first(value):
    """A ranking that puts `value` first and the rest in order."""
    return [value] + [item for item in ORDER if item != value]


def program(path, change=None):
    """Load a program of the kit, or a changed copy of it."""
    source = (ROOT / path).read_text(encoding="utf-8")
    for before, after in change or ():
        assert source.count(before) == 1, before
        source = source.replace(before, after)
    with tempfile.TemporaryDirectory() as folder:
        copy = Path(folder) / Path(path).name
        copy.write_text(source, encoding="utf-8")
        return run_game.load_program(copy)


def holds_by_guess(pairs, plain_mask, state_mask):
    inverse = [oracle.SBOX.index(y) for y in range(16)]
    parity = lambda value: bin(value).count("1") % 2  # noqa: E731
    return [sum(parity(p & plain_mask) == parity(inverse[(c >> 4) ^ g] & state_mask) for p, c in pairs) for g in range(16)]


def wins(path, exercise, games, change=None):
    start = program(path, change)
    with contextlib.redirect_stdout(io.StringIO()):  # the starters print what arrived
        return sum(run_game.play(start(), exercise).won for _ in range(games))


class CipherTests(unittest.TestCase):
    def test_the_separately_computed_values_are_reproduced(self):
        self.assertEqual(list(oracle.SBOX), FIXTURE["sbox"])
        self.assertEqual(list(oracle.WIRING), FIXTURE["wiring"])
        for name, exercise in (("three_rounds", "three-rounds"), ("four_rounds", "four-rounds")):
            expected = FIXTURE[name]
            codebook = fixed_game(exercise).known_pairs(256)
            self.assertEqual([p for p, _ in codebook], list(range(256)))
            for plaintext, ciphertext in expected["vectors"]:
                self.assertEqual(codebook[plaintext], [plaintext, ciphertext])
            holds = holds_by_guess(codebook, *expected["solution_masks"])
            self.assertEqual(holds, expected["solution_holds_by_guess"])
            self.assertEqual(sorted(ORDER, key=lambda g: -abs(holds[g] - 128)), expected["solution_ranking"])
            self.assertEqual(oracle.final_key_nibble(keys_for(exercise)), expected["final_key_nibble"])
        self.assertEqual(holds_by_guess(fixed_game().known_pairs(256), 1, 1), FIXTURE["three_rounds"]["control_holds_by_guess"])
        for step in FIXTURE["lat"].values():
            count = sum(bin(x & step["in"]).count("1") % 2 == bin(oracle.SBOX[x] & step["out"]).count("1") % 2 for x in range(16))
            self.assertEqual(count, step["holds_of_16"])

    def test_with_all_pairs_three_rounds_always_show_the_bias_and_the_control_never(self):
        # A sample of the exhaustive count: the first and the last subkey only flip signs and rename guesses.
        for k1 in range(0, 256, 15):
            for high in range(16):
                codebook = [[p, oracle.encrypt(p, [0, k1, high << 4, 0])] for p in range(256)]
                holds = holds_by_guess(codebook, *SOLUTION_MASKS["three-rounds"])
                self.assertEqual(abs(holds[0] - 128), FIXTURE["exhaustive"]["three_rounds_right_count_off_by"])
                self.assertLess(max(abs(h - 128) for h in holds[1:]), 32)
                self.assertEqual(holds_by_guess(codebook, 1, 1)[0], FIXTURE["exhaustive"]["three_rounds_control_right_count"])


class GameTests(unittest.TestCase):
    def test_info_gives_the_public_facts_and_nothing_else(self):
        for exercise, rounds in (("three-rounds", 3), ("four-rounds", 4)):
            self.assertEqual(oracle.create_game(exercise).info(), {
                "rounds": rounds, "block_bits": 8, "sbox": FIXTURE["sbox"], "wiring": FIXTURE["wiring"],
                "target": "the high nibble (bits 7 to 4) of the final subkey", "pair_budget": 256,
            })
        self.assertEqual(oracle.create_game("three-rounds").info([]), oracle.create_game("three-rounds").info())
        with self.assertRaises(ValueError):
            oracle.create_game("five-rounds")

    def test_every_game_takes_new_keys_and_a_new_order(self):
        keys = [oracle.deal_round_keys(3) for _ in range(2000)]
        self.assertTrue(all(len(k) == 4 and all(0 <= b <= 255 for b in k) for k in keys))
        self.assertGreater(len(set(map(tuple, keys))), 1990)
        self.assertEqual(len(oracle.deal_round_keys(4)), 5)
        for value in range(16):  # about 125 each; 50 is more than six standard deviations away
            self.assertGreater(sum(k[3] >> 4 == value for k in keys), 50)
        starts = {tuple(map(tuple, oracle.create_game("three-rounds").known_pairs(4))) for _ in range(20)}
        self.assertGreater(len(starts), 15)
        # The order of the plaintexts is new too, also under the same subkeys.
        firsts = {tuple(p for p, _ in oracle.Game("three-rounds", round_keys=keys_for("three-rounds")).known_pairs(4)) for _ in range(20)}
        self.assertGreater(len(firsts), 15)
        self.assertEqual(sorted(oracle.deal_order()), list(range(256)))

    def test_pairs_are_distinct_and_continue_where_the_last_call_stopped(self):
        game = oracle.Game("three-rounds", round_keys=keys_for("three-rounds"))
        parts = [game.known_pairs(1), game.known_pairs(100), game.known_pairs(155.0)]
        self.assertEqual([len(part) for part in parts], [1, 100, 155])
        pairs = [pair for part in parts for pair in part]
        self.assertEqual(len({p for p, _ in pairs}), 256)
        self.assertTrue(all(c == oracle.encrypt(p, keys_for("three-rounds")) for p, c in pairs))

    def test_only_the_first_candidate_counts(self):
        nibble = FIXTURE["three_rounds"]["final_key_nibble"]
        won = fixed_game().finish(first(nibble))
        self.assertEqual((won.won, won.title), (True, "Key nibble found: your first candidate was right"))
        self.assertEqual(nibble, 1)
        self.assertEqual(fixed_game().finish(ORDER).title, "The real key nibble was in place 2 of 16")
        last = [v for v in ORDER if v != nibble] + [nibble]
        self.assertFalse(fixed_game().finish(last).won)
        # The low nibble of the final subkey K4 (list place 3) and the high nibble of K3 (place 2) do not count.
        # In four rounds the target is the final subkey K5 (place 4).
        for wrong in (KEYS[3] & 15, KEYS[2] >> 4):
            self.assertNotEqual(wrong, nibble)
            self.assertFalse(fixed_game().finish(first(wrong)).won)
        self.assertTrue(fixed_game("four-rounds").finish(first(KEYS[4] >> 4)).won)

    def test_every_result_is_explained(self):
        game = fixed_game()
        game.known_pairs(64)
        lost = game.finish(first(0))
        self.assertEqual(lost.title, "The real key nibble was in place 2 of 16")
        self.assertEqual(lost.detail, "The high nibble of the final subkey K4 was 1 (hex 1). You used 64 of 256 known pairs. Your first candidate was 0 (hex 0). "
                         "Check that your relation has a bias, and rank the guesses by how far the count of each guess is from half of your pairs, in either direction. With fewer pairs, a wrong guess comes out on top more often.")
        self.assertIn("Your program took no known pairs, so its ranking could only be a guess.", fixed_game().finish(first(15)).detail)
        self.assertEqual(fixed_game().finish(first(1)).detail, "The high nibble of the final subkey K4 was 1 (hex 1). You used 0 of 256 known pairs. Your ranking put the real nibble first.")
        four = fixed_game("four-rounds")
        four.known_pairs(256)
        self.assertIn("K5 was 11 (hex b). You used 256 of 256 known pairs. Your first candidate was 0 (hex 0). With four rounds the bias is much smaller", four.finish(ORDER).detail)
        four = fixed_game("four-rounds")
        four.known_pairs(255)
        self.assertIn("Check that your relation has a bias, and rank the guesses by how far", four.finish(ORDER).detail)

    def test_the_record_has_the_keys_the_ranking_and_the_pairs_used(self):
        game = fixed_game()
        game.known_pairs(30)
        game.known_pairs(10)
        backwards = ORDER[::-1]
        self.assertEqual(game.finish(backwards).record, {"rounds": 3, "round_keys": KEYS[:4], "final_key_nibble": 1,
                                                         "ranking": backwards, "place": 15, "pairs_used": 40})


class RuleTests(unittest.TestCase):
    def test_a_wrong_answer_shape_is_an_error(self):
        game = oracle.create_game("three-rounds")
        self.assertEqual(oracle.read_answer(tuple(ORDER)), ORDER)
        self.assertEqual(oracle.read_answer([float(v) for v in ORDER]), ORDER)
        for wrong in (None, 7, "fedcba9876543210", bytes(16), {0: 1}):
            with self.assertRaisesRegex(TypeError, "must return a list of all 16 candidates 0 to 15, the most likely first"):
                game.finish(wrong)
        for length in (0, 1, 15, 17):
            with self.assertRaisesRegex(ValueError, f"must return all 16 candidates, but your list has {length} {'item' if length == 1 else 'items'}"):
                oracle.read_answer([v % 16 for v in range(length)])
        for wrong in (16, -1, 0.5, True, None, "3", [3]):
            with self.assertRaisesRegex(ValueError, "The item at position 5 of your list is not a whole number from 0 to 15"):
                oracle.read_answer(ORDER[:5] + [wrong] + ORDER[6:])
        with self.assertRaisesRegex(ValueError, "Your list has the candidate 4 more than once. Each number from 0 to 15 must appear exactly once."):
            oracle.read_answer(ORDER[:9] + [4] + ORDER[10:])

    def test_a_wrong_request_is_an_error(self):
        for wrong in ((), (0,), (-1,), (257,), (2.5,), (True,), ("4",), (None,), ([4],), (4, 5), (2**53,)):
            with self.assertRaisesRegex(ValueError, r"Call oracle\.known_pairs\(count\) with one whole number from 1 to 256: how many new pairs you want\."):
                oracle.create_game("three-rounds").known_pairs(*wrong)
        for wrong in (("please",), (0,), ([1],), (None,)):
            with self.assertRaisesRegex(TypeError, "nothing between the parentheses"):
                oracle.create_game("three-rounds").info(*wrong)

    def test_the_budget_and_the_info_limit(self):
        game = oracle.create_game("three-rounds")
        for _ in range(oracle.INFO_LIMIT):
            game.info()
        with self.assertRaisesRegex(RuntimeError, "at most 8 calls"):
            game.info()
        game = oracle.create_game("four-rounds")
        self.assertEqual(len(game.known_pairs(200)), 200)
        self.assertEqual(len(game.known_pairs(56)), 56)
        with self.assertRaisesRegex(RuntimeError, "Over budget: this game allows 256 queries in total, and this call to oracle.known_pairs with 1 input brings your total to 257."):
            game.known_pairs(1)
        game = oracle.create_game("three-rounds")
        game.known_pairs(255)
        with self.assertRaisesRegex(RuntimeError, "with 2 inputs brings your total to 257"):
            game.known_pairs(2)

    def test_the_first_broken_rule_ends_the_game_even_when_caught(self):
        source = "def recover(oracle):\n    try:\n        oracle.known_pairs(0)\n    except Exception:\n        pass\n    return list(range(16))\n"
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "three_rounds.py"
            path.write_text(source, encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "one whole number from 1 to 256"):
                run_game.play(run_game.load_program(path)(), "three-rounds")


class ProgramTests(unittest.TestCase):
    def test_the_worked_solution_wins_and_the_control_loses(self):
        self.assertEqual(wins("solutions/three_rounds.py", "three-rounds", 10), 10)
        self.assertEqual(wins("solutions/three_rounds.py", "three-rounds", 10, CONTROL), 0)

    def test_the_starters_only_guess(self):
        # A fixed order wins 1 game in 16. 12 or more of 40 has a chance below one in a million.
        for exercise in oracle.EXERCISES:
            self.assertLess(wins(f"starters/{exercise.replace('-', '_')}.py", exercise, 40), 12)

    def test_four_rounds_the_worked_program_wins_about_a_third(self):
        start = program("solutions/four_rounds.py")
        game = fixed_game("four-rounds")
        lost = game.finish(start()(game))
        self.assertEqual(lost.title, "The real key nibble was in place 7 of 16")
        won, total = FIXTURE["exhaustive"]["four_rounds_solution_wins"]
        self.assertAlmostEqual(won / total, 0.3452, places=4)
        # 60 games at p = 0.345: 5 to 37 wins is more than four standard deviations on each side.
        self.assertTrue(5 <= wins("solutions/four_rounds.py", "four-rounds", 60) <= 37)

    def test_run_game_runs_as_a_command(self):
        result = subprocess.run([sys.executable, "-B", "run_game.py", "solutions/three_rounds.py", "--trials", "3"],
                                cwd=ROOT, capture_output=True, text=True, timeout=120, check=True)
        self.assertIn("three-rounds: 3/3 wins", result.stdout)
        result = subprocess.run([sys.executable, "-B", "run_game.py", "starters/four_rounds.py", "--trials", "2"],
                                cwd=ROOT, capture_output=True, text=True, timeout=120, check=True)
        self.assertIn("four-rounds: ", result.stdout)
        self.assertIn("first pairs:", result.stdout)


if __name__ == "__main__":
    unittest.main()
