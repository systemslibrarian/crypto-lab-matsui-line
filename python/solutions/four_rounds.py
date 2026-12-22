# Worked program: the same counting on the full cipher with four rounds.
#
# The relation must now cross three rounds. This is the relation that the
# first exhibit uses when you choose four rounds: the XOR of plaintext bits
# 7 and 3 is equal to bit 6 of U, the input of the last S-box layer. Its
# trail has bias 9/256, which is 3.6 times smaller than 1/8. Matsui's rule
# says that you then need about 13 times as many pairs, but this cipher has
# only 256 plaintexts.

PLAIN_MASK = 0b1000_1000  # plaintext bits 7 and 3
STATE_MASK = 0b0100  # bit 6 of U is bit 2 of its high half
PAIRS = 256  # all of them


def parity(value):
    """1 if the value has an odd number of 1 bits, otherwise 0."""
    return bin(value).count("1") % 2


def recover(oracle) -> list[int]:
    sbox = oracle.info()["sbox"]
    inverse = [sbox.index(y) for y in range(16)]
    pairs = oracle.known_pairs(PAIRS)
    distance = []
    for guess in range(16):
        holds = 0
        for plaintext, ciphertext in pairs:
            # Undo the final key and the last S-box with this guess: this gives the high half of U.
            u = inverse[(ciphertext >> 4) ^ guess]
            if parity(plaintext & PLAIN_MASK) == parity(u & STATE_MASK):
                holds += 1
        # The key decides whether the relation holds more or less often than half the time.
        distance.append(abs(holds - len(pairs) / 2))
    # The guess with the largest distance from one half comes first.
    return sorted(range(16), key=lambda guess: -distance[guess])
