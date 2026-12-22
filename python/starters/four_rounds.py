# Rank the 16 guesses for one nibble of the final subkey, now with four rounds.
#
# The full toy cipher has 8-bit blocks and four rounds:
#     state = plaintext
#     for r in 1, 2, 3, 4:
#         state = S(state XOR Kr)          # the 4-bit S-box on both halves
#         if r < 4: state = wiring(state)  # bit i moves to bit wiring[i]
#     ciphertext = state XOR K5
# The subkeys K1 to K5 are new random bytes in every game.
#
# Return all 16 values of the high nibble of K5 (bits 7 to 4), the most
# likely value first. You win the game when your first value is right.


def recover(oracle) -> list[int]:
    facts = oracle.info()  # the S-box, the wiring, the rounds and the budget
    pairs = oracle.known_pairs(16)  # 16 new [plaintext, ciphertext] pairs, at most 256 per game
    print("rounds:", facts["rounds"], "first pairs:", pairs[:3])

    # TODO: use a relation across three rounds, score each guess of the key
    # nibble, then sort the 16 guesses by their score, the best one first.
    ranking = list(range(16))
    return ranking
