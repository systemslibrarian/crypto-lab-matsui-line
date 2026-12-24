# Matsui's Line: Python kit

This kit plays the Challenge of the Matsui Line page on your own computer. You write a linear
attack on the lab's toy cipher, and you measure how often it finds one nibble of the final
subkey from known plaintexts. You need Python 3.10 or newer and nothing else.

## Start here

```
python3 run_game.py starters/three_rounds.py
python3 run_game.py solutions/three_rounds.py --trials 20
```

`run_game.py` reads the exercise from the file name. Each game starts your program again with new
subkeys. At the end you see the number of wins, the success rate and a 95% interval for the
true success rate.

## The cipher

An 8-bit block. Round r XORs the subkey Kr, runs the 4-bit S-box on both 4-bit halves, and then
moves the bits with the wiring. The last round has no wiring. After the last round, the final
subkey K(R+1) is XORed. With R rounds:

```
state = plaintext
for r in range(1, R + 1):
    state = S(state ^ K[r])        # S on the high half and on the low half
    if r < R:
        state = wiring(state)      # bit i moves to bit wiring[i]
ciphertext = state ^ K[R + 1]
```

- S-box (Heys): `[14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7]`
- wiring: `[7, 3, 6, 2, 5, 1, 4, 0]`
- Bits are counted from 0 (the lowest bit) to 7 (the highest bit).
- U is the state that goes into the last S-box layer. The page calls it U as well, and exhibit 3
  marks it as the attack target. U7 is bit 7 of U, and P3 is bit 3 of the plaintext.

The subkeys K1 to K(R+1) are independent random bytes, new in every game. The page numbers them
from 1 in the same way. The exhibits on the page make them from one 16-bit key instead. With only
65,536 such keys, a program could try them all, so the game does not use that key schedule.

## The exercises

| Exercise | Rounds | Your program returns |
| --- | --- | --- |
| `three-rounds` | 3, as in the first exhibit | all 16 values of the high nibble of K4, the most likely first |
| `four-rounds` | 4, the full cipher | all 16 values of the high nibble of K5, the most likely first |

Your function is `def recover(oracle) -> list[int]:`. It returns a list of the 16 numbers 0 to 15,
each exactly once. **You win a game when the first number is the high nibble (bits 7 to 4) of the
final subkey.** Nothing else counts. The result also tells you where the real nibble stood in
your list and how many known pairs you used.

### What the oracle offers

- `oracle.known_pairs(count)` returns `count` new pairs `[plaintext, ciphertext]`. `count` is a
  whole number from 1 to 256. A game allows 256 pairs in total, which is every plaintext of this
  cipher. No plaintext comes twice, and a second call continues where the first one stopped.
- `oracle.info()` is free, up to 8 times per game. It returns the rounds, the block size, the
  S-box, the wiring, the target and the budget. It returns nothing secret.

You choose how many pairs to use. Fewer pairs are cheaper but lose more games.

### A relation to start from

The first exhibit of the page shows the relation that it uses: for three rounds, the XOR of
plaintext bits 3 and 0 is equal to the XOR of bits 7 and 6 of U, with bias 1/8. For four rounds it
shows plaintext bits 7 and 3 against bit 6 of U, with bias −9/256. The sign does not matter,
because you rank the guesses by the distance from one half. Exhibit 4 shows the S-box table
that such relations come from. You may also find your own relation.

## How the game ends

- A wrong answer shape stops the run as an error: not a list, not 16 items, an item that is not a
  whole number from 0 to 15, or a number that comes twice.
- A wrong request stops the run as an error: `known_pairs` without one whole number from 1 to 256,
  more than 256 pairs in one game, more than 8 calls to `info()`, or `info()` with an argument.
- An exception in your program stops the run. An error is never counted as a win, even when your
  program catches it.

## What to expect

- A program that only guesses wins 1 game in 16 (6.25%).
- The worked solution for three rounds uses all 256 pairs and wins every game. With all 256
  plaintexts this was checked for every possible set of subkeys.
- The same solution with the relation plaintext bit 0 against bit 4 of U, whose bias is zero for
  every key, loses every game.
- The same counting with the four-round relation wins about 34.5% of games with all 256 pairs.
  This number was counted exactly over all subkeys.
- Matsui's formula, `Phi(2 * |bias| * sqrt(N))`, is about one counter. `Phi` is the normal
  distribution function; in Python it is `statistics.NormalDist().cdf`. You rank 16 counters, so
  with few pairs you win much less often than the formula says. Measure it.

As on the page, your program runs in its own Python process and gets only the methods of the oracle.
The secret values stay in the other process. Your program may use 4 seconds for each game. An error, a
broken rule or more time than that ends the whole run, and the stopped game is not a win and not a loss.

## What is in the kit

| File | What it is |
| --- | --- |
| `oracle.py` | the game: the cipher, the rules and the limits |
| `run_game.py` | runs your program against fresh games and counts the wins |
| `starters/` | one starting point for each exercise, with one `# TODO` |
| `solutions/` | the worked solutions, with comments |
| `fixtures/linear-key-ranking.json` | values computed with a separate script, for the tests |
| `tests/test_kit.py` | checks that the kit plays by the page's rules |
| `labkit/helpers.py` | small helpers that the page also offers |

Run the checks with `python3 -m unittest discover -s tests` from this folder.

The cipher is a classroom toy. On an 8-bit block, other methods can also find the key nibble, and
the game does not forbid them. Nothing here says anything about a real block cipher.
