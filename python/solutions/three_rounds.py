# Worked solution: Matsui's Algorithm 2 on the three-round toy cipher.
#
# The relation of the first exhibit: the XOR of plaintext bits 3 and 0 is
# equal to the XOR of bits 7 and 6 of U, the input of the last S-box layer.
# Its bias is 1/8. For one key it holds for about 5/8 of all plaintexts, for
# another key for about 3/8. The program undoes the last round under each
# guess of the key nibble and counts how often the relation holds. Under the
# right guess the count shows the bias. Under a wrong guess, U is wrong, and
# the count usually stays nearer to one half.

PLAIN_MASK = 0b0000_1001  # plaintext bits 3 and 0
STATE_MASK = 0b1100  # bits 7 and 6 of U are bits 3 and 2 of its high half
PAIRS = 256  # all of them. Try fewer, and measure how often you still win.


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
