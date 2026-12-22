import type { StudentGame, StudentOutcome } from 'crypto-lab-hidden-bit/experiments';
import { describe, expect, it } from 'vitest';

import fixture from '../../python/fixtures/linear-key-ranking.json';
import type { Rng } from '../crypto/rng.js';
import { dot } from '../crypto/sbox.js';
import { encrypt } from '../crypto/spn.js';
import {
  CANDIDATES,
  createRankingChallenge,
  dealRoundKeys,
  EXERCISE_ROUNDS,
  evaluateRanking,
  explainRanking,
  finalKeyNibble,
  INFO_LIMIT,
  PAIR_BUDGET,
  SBOX,
  TARGET,
  type RankingExercise,
} from './linear-key-ranking';

type Game = StudentGame<number[]>;
type Pair = [number, number];
const KEYS = fixture.round_keys;
const keyFor = (rounds: number) => ({ masterKey: 0, subkeys: KEYS.slice(0, rounds + 1) });
/** A byte source that always gives 0. The lab's sampler then hands out plaintexts 0, 1, 2, ... in order. */
const inOrder: Rng = { next: () => 0, nextByte: () => 0 };

const pairs = async (game: Game, count: unknown): Promise<Pair[]> => await game.oracles.known_pairs!(count as never) as Pair[];
const answer = async (game: Game, value: unknown): Promise<StudentOutcome> => game.finish(game.parseResult(value));

/** How often the relation holds for each guess: the counting of the worked solution. */
function holdsByGuess(known: readonly Pair[], plainMask: number, stateMask: number): number[] {
  return Array.from({ length: 16 }, (_, guess) =>
    known.filter(([plaintext, ciphertext]) => dot(plainMask, plaintext) === dot(stateMask, SBOX.inverse[(ciphertext >> 4) ^ guess]!)).length);
}

/** The ranking of the worked solution: farthest from half first, equal values in the order 0 to 15. */
function rank(known: readonly Pair[], plainMask: number, stateMask: number): number[] {
  const far = holdsByGuess(known, plainMask, stateMask).map((holds) => Math.abs(holds - known.length / 2));
  return [...Array(16).keys()].sort((a, b) => far[b]! - far[a]!);
}

/** The same counts as holdsByGuess, grouped first by the ciphertext's high nibble: 512 steps instead of 8,192. */
function fastHolds(known: readonly Pair[], plainMask: number, stateMask: number): number[] {
  const signed = new Array<number>(16).fill(0);
  for (const [plaintext, ciphertext] of known) signed[ciphertext >> 4] += dot(plainMask, plaintext) ? -1 : 1;
  return Array.from({ length: 16 }, (_, guess) => {
    let sum = 0;
    for (let high = 0; high < 16; high += 1) sum += dot(stateMask, SBOX.inverse[high ^ guess]!) ? -signed[high]! : signed[high]!;
    return (known.length + sum) / 2;
  });
}

/** The ranking that rank() gives, from counts that are already known. */
const order = (holds: readonly number[], total: number): number[] =>
  [...Array(16).keys()].sort((a, b) => Math.abs(holds[b]! - total / 2) - Math.abs(holds[a]! - total / 2));

const SOLUTION: Record<RankingExercise, [number, number]> = { 'three-rounds': [0x09, 0x0c], 'four-rounds': [0x88, 0x04] };
const CONTROL: [number, number] = [0x01, 0x01];

async function play(exercise: RankingExercise, masks: [number, number], count = PAIR_BUDGET): Promise<StudentOutcome> {
  const game = createRankingChallenge(exercise);
  return answer(game, rank(await pairs(game, count), ...masks));
}

describe("Matsui's Line Challenge", () => {
  it('pins the limits and discloses the public facts and nothing else', async () => {
    expect([PAIR_BUDGET, INFO_LIMIT, CANDIDATES, EXERCISE_ROUNDS]).toEqual([256, 8, 16, { 'three-rounds': 3, 'four-rounds': 4 }]);
    for (const [exercise, rounds] of [['three-rounds', 3], ['four-rounds', 4]] as const) {
      expect(await createRankingChallenge(exercise).oracles.info!([])).toEqual({
        rounds,
        block_bits: 8,
        sbox: fixture.sbox,
        wiring: fixture.wiring,
        target: 'the high nibble (bits 7 to 4) of the final subkey',
        pair_budget: 256,
      });
    }
    expect(TARGET).toContain('high nibble');
    expect(() => createRankingChallenge('five-rounds' as never)).toThrow(/unknown exercise/);
  });

  it('reproduces the separately computed ciphertexts, counts and rankings', async () => {
    for (const [name, rounds] of [['three_rounds', 3], ['four_rounds', 4]] as const) {
      const expected = fixture[name];
      const game = createRankingChallenge(rounds === 3 ? 'three-rounds' : 'four-rounds', { key: keyFor(rounds), rng: inOrder });
      const codebook = await pairs(game, 256);
      expect(codebook.map(([plaintext]) => plaintext)).toEqual([...Array(256).keys()]);
      for (const [plaintext, ciphertext] of expected.vectors) {
        expect(codebook[plaintext!], `${name} ${plaintext}`).toEqual([plaintext, ciphertext]);
        expect(encrypt(plaintext!, keyFor(rounds), SBOX, rounds)).toBe(ciphertext);
      }
      const [plainMask, stateMask] = expected.solution_masks as [number, number];
      expect(holdsByGuess(codebook, plainMask, stateMask)).toEqual(expected.solution_holds_by_guess);
      expect(rank(codebook, plainMask, stateMask)).toEqual(expected.solution_ranking);
      expect(fastHolds(codebook, plainMask, stateMask)).toEqual(expected.solution_holds_by_guess);
      expect(order(expected.solution_holds_by_guess, 256)).toEqual(expected.solution_ranking);
      expect(finalKeyNibble(keyFor(rounds), rounds)).toBe(expected.final_key_nibble);
    }
    const three = createRankingChallenge('three-rounds', { key: keyFor(3), rng: inOrder });
    expect(holdsByGuess(await pairs(three, 256), 0x01, 0x01)).toEqual(fixture.three_rounds.control_holds_by_guess);
    // The two S-box approximations of the trail, from the S-box table alone.
    for (const step of Object.values(fixture.lat)) {
      expect(SBOX.table.filter((y, x) => dot(step.in, x) === dot(step.out, y)).length).toBe(step.holds_of_16);
    }
  });

  it('three rounds: the worked counting wins fresh games, and the zero-bias relation loses them', async () => {
    for (let trial = 0; trial < 12; trial += 1) {
      expect(await play('three-rounds', SOLUTION['three-rounds'])).toMatchObject({ won: true, title: 'Key nibble found: your first candidate was right' });
      const lost = await play('three-rounds', CONTROL);
      expect(lost.won).toBe(false);
      expect(lost.title).toMatch(/^The real key nibble was in place ([2-9]|1[0-6]) of 16$/);
    }
  });

  it('four rounds: the same counting loses the fixed game, with the real nibble in place 7', async () => {
    const game = createRankingChallenge('four-rounds', { key: keyFor(4), rng: inOrder });
    const lost = await answer(game, rank(await pairs(game, 256), ...SOLUTION['four-rounds']));
    expect(lost).toMatchObject({ won: false, title: 'The real key nibble was in place 7 of 16' });
    expect(lost.detail).toContain('With four rounds the bias is much smaller');
  });

  it('takes new subkeys and a new order of plaintexts for every game', async () => {
    const keys = Array.from({ length: 4000 }, () => dealRoundKeys(3).subkeys);
    expect(keys.every((subkeys) => subkeys.length === 4 && subkeys.every((byte) => Number.isInteger(byte) && byte >= 0 && byte <= 255))).toBe(true);
    expect(dealRoundKeys(4).subkeys).toHaveLength(5);
    expect(new Set(keys.map(String)).size).toBeGreaterThan(3990);
    // 4000 draws of each nibble: every value appears about 250 times; 150 is more than six standard deviations away.
    for (let value = 0; value < 16; value += 1) {
      expect(keys.filter((subkeys) => subkeys[3]! >> 4 === value).length).toBeGreaterThan(150);
    }
    const firsts = new Set<string>();
    for (let trial = 0; trial < 20; trial += 1) {
      const game = createRankingChallenge('three-rounds', { key: keyFor(3) });
      firsts.add(String(await pairs(game, 4)));
    }
    expect(firsts.size).toBeGreaterThan(15);
    // The game itself uses the new keys. A fixed ranking wins 1 game in 16: 60 of 300 is more than six standard deviations away.
    let wins = 0;
    for (let trial = 0; trial < 300; trial += 1) wins += Number((await answer(createRankingChallenge('three-rounds'), [...Array(16).keys()])).won);
    expect(wins).toBeGreaterThan(0);
    expect(wins).toBeLessThan(60);
  }, 30_000);

  it('hands out every plaintext at most once, and later calls continue where the earlier stopped', async () => {
    const game = createRankingChallenge('three-rounds', { key: keyFor(3) });
    const parts = [await pairs(game, 1), await pairs(game, 100), await pairs(game, 155)];
    expect(parts.map((part) => part.length)).toEqual([1, 100, 155]);
    const all = parts.flat();
    expect(new Set(all.map(([plaintext]) => plaintext)).size).toBe(256);
    for (const [plaintext, ciphertext] of all) expect(ciphertext).toBe(encrypt(plaintext, keyFor(3), SBOX, 3));
  });

  it('wins only when the first candidate is the high nibble of the final subkey', async () => {
    const nibble = fixture.three_rounds.final_key_nibble;
    const others = [...Array(16).keys()].filter((value) => value !== nibble);
    expect(evaluateRanking(nibble, [nibble, ...others])).toEqual({ place: 1, won: true });
    expect(evaluateRanking(nibble, [others[0]!, nibble, ...others.slice(1)])).toEqual({ place: 2, won: false });
    expect(evaluateRanking(nibble, [...others, nibble])).toEqual({ place: 16, won: false });
    const fixed = () => createRankingChallenge('three-rounds', { key: keyFor(3), rng: inOrder });
    expect((await answer(fixed(), [nibble, ...others])).won).toBe(true);
    expect(await answer(fixed(), [...others, nibble])).toMatchObject({ won: false, title: 'The real key nibble was in place 16 of 16' });
    // Neither the low nibble of the final subkey K4 (subkeys[3]) nor the high nibble of K3 (subkeys[2]) counts.
    const low = KEYS[3]! & 0xf;
    const before = KEYS[2]! >> 4;
    expect([low, before].includes(nibble)).toBe(false);
    for (const wrong of [low, before]) {
      expect((await answer(fixed(), [wrong, ...[...Array(16).keys()].filter((value) => value !== wrong)])).won).toBe(false);
    }
    // In the four-round game the target is the final subkey K5 (subkeys[4]), not K4.
    const four = KEYS[4]! >> 4;
    expect((await answer(createRankingChallenge('four-rounds', { key: keyFor(4) }), [four, ...[...Array(16).keys()].filter((value) => value !== four)])).won).toBe(true);
  });

  it('explains a win and every kind of loss in plain words', () => {
    const say = (ranking: number[], used: number, rounds: number): string => {
      const { title, detail } = explainRanking(1, ranking, used, rounds);
      return `${title}: ${detail}`;
    };
    const order = [...Array(16).keys()];
    expect(say([1, 0, ...order.slice(2)], 200, 3)).toBe('Key nibble found: your first candidate was right: The high nibble of the final subkey K4 was 1 (hex 1). You used 200 of 256 known pairs. Your ranking put the real nibble first.');
    expect(say(order, 64, 3)).toBe('The real key nibble was in place 2 of 16: The high nibble of the final subkey K4 was 1 (hex 1). You used 64 of 256 known pairs. Your first candidate was 0 (hex 0). Check that your relation has a bias, and rank the guesses by how far the count of each guess is from half of your pairs, in either direction. With fewer pairs, a wrong guess comes out on top more often.');
    expect(say([15, ...order.slice(0, 15)], 0, 3)).toContain('place 3 of 16: The high nibble of the final subkey K4 was 1 (hex 1). You used 0 of 256 known pairs. Your first candidate was 15 (hex f). Your program took no known pairs, so its ranking could only be a guess.');
    expect(say(order, 256, 4)).toContain('final subkey K5 was 1 (hex 1). You used 256 of 256 known pairs. Your first candidate was 0 (hex 0). With four rounds the bias is much smaller, so even all 256 pairs often leave a wrong guess on top.');
    expect(say(order, 0, 4)).toContain('Your program took no known pairs');
    expect(say(order, 255, 4)).toContain('You used 255 of 256 known pairs. Your first candidate was 0 (hex 0). Check that your relation has a bias, and rank the guesses by how far');
  });

  it('stops the game on an answer that is not a ranking of the 16 candidates', () => {
    const { parseResult } = createRankingChallenge('three-rounds');
    const order = [...Array(16).keys()];
    expect(parseResult([...order].reverse())).toEqual([...order].reverse());
    for (const wrong of [null, 7, 'fedcba9876543210', new Uint8Array(16), { 0: 1 }]) {
      expect(() => parseResult(wrong)).toThrow('recover(oracle) must return a list of all 16 candidates 0 to 15, the most likely first.');
    }
    for (const length of [0, 1, 15, 17]) {
      expect(() => parseResult(Array.from({ length }, (_, index) => index % 16))).toThrow(`must return all 16 candidates, but your list has ${length} ${length === 1 ? 'item' : 'items'}.`);
    }
    for (const wrong of [16, -1, 0.5, true, null, '3', [3]]) {
      expect(() => parseResult(order.map((value, index) => (index === 5 ? wrong : value)))).toThrow('The item at position 5 of your list is not a whole number from 0 to 15.');
    }
    expect(() => parseResult(order.map((value, index) => (index === 9 ? 4 : value)))).toThrow('Your list has the candidate 4 more than once. Each number from 0 to 15 must appear exactly once.');
  });

  it('stops the game on a wrong request', async () => {
    for (const wrong of [[], 0, -1, 257, 2.5, true, '4', null, [4], [4, 5], 2 ** 53]) {
      const game = createRankingChallenge('three-rounds');
      await expect(pairs(game, wrong)).rejects.toThrow('Call oracle.known_pairs(count) with one whole number from 1 to 256: how many new pairs you want.');
      await expect(game.oracles.info!([])).rejects.toThrow(/ended/);
    }
    for (const argument of ['please', 0, [1], null]) {
      await expect(createRankingChallenge('three-rounds').oracles.info!(argument as never)).rejects.toThrow(/nothing between the parentheses/);
    }
    expect(await pairs(createRankingChallenge('four-rounds'), 256)).toHaveLength(256);
  });

  it('allows 256 known pairs and eight free info calls in one game', async () => {
    const game = createRankingChallenge('three-rounds');
    for (let call = 0; call < INFO_LIMIT; call += 1) await game.oracles.info!([]);
    expect(await pairs(game, 200)).toHaveLength(200);
    expect(await pairs(game, 56)).toHaveLength(56);
    await expect(pairs(game, 1)).rejects.toThrow('Over budget: this game allows 256 queries in total, and this call to oracle.known_pairs with 1 input brings your total to 257.');
    const greedy = createRankingChallenge('four-rounds');
    await pairs(greedy, 255);
    await expect(pairs(greedy, 2)).rejects.toThrow(/with 2 inputs brings your total to 257/);
    const curious = createRankingChallenge('three-rounds');
    for (let call = 0; call < INFO_LIMIT; call += 1) await curious.oracles.info!([]);
    await expect(curious.oracles.info!([])).rejects.toThrow(/at most 8 calls/);
  });

  it('records the subkeys, the ranking, the place and the pairs used', async () => {
    const game = createRankingChallenge('three-rounds', { key: keyFor(3), rng: inOrder });
    await pairs(game, 30);
    await pairs(game, 10);
    const ranking = [...Array(16).keys()].reverse();
    expect((await answer(game, ranking)).record).toEqual({
      rounds: 3,
      round_keys: KEYS.slice(0, 4),
      final_key_nibble: fixture.three_rounds.final_key_nibble,
      ranking,
      place: 16 - fixture.three_rounds.final_key_nibble,
      pairs_used: 40,
    });
    const four = createRankingChallenge('four-rounds', { key: keyFor(4), rng: inOrder });
    expect((await answer(four, ranking)).record).toMatchObject({ rounds: 4, round_keys: KEYS, final_key_nibble: 11, pairs_used: 0 });
  });

  it('over every class of subkeys, three rounds always rank the real nibble first with all 256 pairs, and the control never', () => {
    // The subkeys are numbered from 1 as on the page; here they are named by their array place.
    // subkeys[0] only flips the sign of every count, subkeys[3] only renames the guesses, and the low nibble of
    // subkeys[2] never reaches the counted bits. So the 4,096 classes of subkeys[1] and the high nibble of
    // subkeys[2] cover all 2^32 keys. subkeys[3] = 0xF0 puts the real guess 15 last among equal scores, so a win here means that it stands alone.
    let solution = 0;
    let control = 0;
    const solutionOff = new Set<number>();
    const controlOff = new Set<number>();
    const codebook: Pair[] = Array.from({ length: 256 }, (_, plaintext) => [plaintext, 0]);
    for (let k1 = 0; k1 < 256; k1 += 1) {
      for (let high = 0; high < 16; high += 1) {
        const key = { masterKey: 0, subkeys: [0, k1, high << 4, 0xf0] };
        for (const pair of codebook) pair[1] = encrypt(pair[0], key, SBOX, 3);
        const holds = fastHolds(codebook, ...SOLUTION['three-rounds']);
        const zero = fastHolds(codebook, ...CONTROL);
        if (order(holds, 256)[0] === 15) solution += 1;
        if (order(zero, 256)[0] === 15) control += 1;
        solutionOff.add(Math.abs(holds[15]! - 128));
        controlOff.add(zero[15]!);
      }
    }
    expect([solution * 16, 4096 * 16]).toEqual(fixture.exhaustive.three_rounds_solution_wins);
    expect([control * 16, 4096 * 16]).toEqual(fixture.exhaustive.three_rounds_control_wins);
    expect([...solutionOff]).toEqual([fixture.exhaustive.three_rounds_right_count_off_by]);
    expect([...controlOff]).toEqual([fixture.exhaustive.three_rounds_control_right_count]);
  }, 60_000);

  it('four rounds: the worked counting wins about a third of fresh games, as the exhaustive count says', async () => {
    const [won, total] = fixture.exhaustive.four_rounds_solution_wins as [number, number];
    expect(won / total).toBeCloseTo(0.3452, 4);
    let wins = 0;
    for (let trial = 0; trial < 400; trial += 1) wins += Number((await play('four-rounds', SOLUTION['four-rounds'])).won);
    // 400 games at p = 0.345: the standard deviation is 9.5 wins, and 90 to 186 is more than five of them on each side.
    expect(wins).toBeGreaterThan(90);
    expect(wins).toBeLessThan(186);
  }, 60_000);
});
