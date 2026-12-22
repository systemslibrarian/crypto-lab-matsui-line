/**
 * Challenge game: rank the 16 guesses for one nibble of the final subkey from known plaintexts.
 *
 * The cipher is the lab's own toy SPN (`encrypt` in ../crypto/spn.ts) with the Heys S-box and the
 * lab's bit wiring. Every game takes new subkeys and a new order of the 256 plaintexts. The
 * student's program asks for known plaintext/ciphertext pairs, at most 256 per game, and returns all
 * 16 values of the high nibble of the final subkey, the most likely value first.
 *
 *   three-rounds  the cipher with three rounds, as in the first exhibit
 *   four-rounds   the full cipher with four rounds
 *
 * The subkeys are independent random bytes, not the exhibits' 16-bit key schedule: with only
 * 65,536 master keys, a program could find the key by trying them all on three or four pairs.
 * The page numbers the subkeys from 1: `subkeys[0]` is K1 and `subkeys[rounds]` is the final subkey K(R+1).
 */

import { createBudgetedGame, type KitJudgement, type StudentGame, type WireValue } from 'crypto-lab-hidden-bit/experiments';

import { collectDistinctKnownPairs, type KnownPair } from '../crypto/attack.js';
import { getPermutation } from '../crypto/permutation.js';
import type { Rng } from '../crypto/rng.js';
import { getSbox } from '../crypto/sbox.js';
import { FULL_ROUNDS, takeNibble, type SpnKey } from '../crypto/spn.js';

export type RankingExercise = 'three-rounds' | 'four-rounds';
export const EXERCISE_ROUNDS: Readonly<Record<RankingExercise, number>> = { 'three-rounds': 3, 'four-rounds': FULL_ROUNDS };
/** Known pairs that one game allows. The cipher has only 256 plaintexts, so this is the whole codebook. */
export const PAIR_BUDGET = 256;
/** `oracle.info()` is free and always returns the same values. */
export const INFO_LIMIT = 8;
export const CANDIDATES = 16;
export const SBOX = getSbox('heys');
export const TARGET = 'the high nibble (bits 7 to 4) of the final subkey';

/** Random bytes from the platform's cryptographic generator, in the shape the lab's sampler wants. */
export const secureRng: Rng = {
  nextByte(): number {
    return crypto.getRandomValues(new Uint8Array(1))[0]!;
  },
  next(): number {
    return crypto.getRandomValues(new Uint32Array(1))[0]! / 2 ** 32;
  },
};

/** New independent subkeys K1 .. K(R+1), one random byte each. `masterKey` is not used by `encrypt`. */
export function dealRoundKeys(rounds: number): SpnKey {
  return { masterKey: 0, subkeys: Array.from(crypto.getRandomValues(new Uint8Array(rounds + 1))) };
}

/** The nibble that the program must put first: the high nibble of the final subkey. */
export function finalKeyNibble(key: SpnKey, rounds: number): number {
  return takeNibble(key.subkeys[rounds]!, 'high');
}

/** The public facts of one exercise. Nothing here depends on the key. */
export function publicInfo(rounds: number): WireValue {
  return {
    rounds,
    block_bits: 8,
    sbox: [...SBOX.table],
    wiring: [...getPermutation()],
    target: TARGET,
    pair_budget: PAIR_BUDGET,
  };
}

export interface RankingEvaluation {
  /** Place of the real nibble in the ranking, counted from 1. */
  readonly place: number;
  readonly won: boolean;
}

/** The only win condition: the first candidate is the real nibble. */
export function evaluateRanking(nibble: number, ranking: readonly number[]): RankingEvaluation {
  return { place: ranking.indexOf(nibble) + 1, won: ranking[0] === nibble };
}

const named = (value: number): string => `${value} (hex ${value.toString(16)})`;

/** Say what happened in plain words. The number of pairs that the program took points to the reason. */
export function explainRanking(
  nibble: number,
  ranking: readonly number[],
  used: number,
  rounds: number,
): { readonly title: string; readonly detail: string } {
  const { place, won } = evaluateRanking(nibble, ranking);
  const facts = `The high nibble of the final subkey K${rounds + 1} was ${named(nibble)}. You used ${used} of ${PAIR_BUDGET} known pairs.`;
  if (won) {
    return { title: 'Key nibble found: your first candidate was right', detail: `${facts} Your ranking put the real nibble first.` };
  }
  let reason = 'Check that your relation has a bias, and rank the guesses by how far the count of each guess is from half of your pairs, in either direction. With fewer pairs, a wrong guess comes out on top more often.';
  if (used === 0) reason = 'Your program took no known pairs, so its ranking could only be a guess.';
  else if (rounds === FULL_ROUNDS && used === PAIR_BUDGET) reason = 'With four rounds the bias is much smaller, so even all 256 pairs often leave a wrong guess on top.';
  return {
    title: `The real key nibble was in place ${place} of ${CANDIDATES}`,
    detail: `${facts} Your first candidate was ${named(ranking[0]!)}. ${reason}`,
  };
}

const isWhole = (value: unknown, lowest: number, highest: number): value is number =>
  Number.isSafeInteger(value) && (value as number) >= lowest && (value as number) <= highest;

/** Check the argument of `known_pairs`. A wrong one ends the game as an error. */
export function readCount(argument: unknown): number {
  if (!isWhole(argument, 1, PAIR_BUDGET)) {
    throw new Error(`Call oracle.known_pairs(count) with one whole number from 1 to ${PAIR_BUDGET}: how many new pairs you want.`);
  }
  return argument;
}

/** Check the shape of the answer. A wrong shape is an error, never a loss. */
export function readRanking(raw: unknown): number[] {
  if (!Array.isArray(raw)) {
    throw new Error(`recover(oracle) must return a list of all ${CANDIDATES} candidates 0 to 15, the most likely first. A single number, text and bytes are not accepted.`);
  }
  if (raw.length !== CANDIDATES) {
    throw new Error(`recover(oracle) must return all ${CANDIDATES} candidates, but your list has ${raw.length} ${raw.length === 1 ? 'item' : 'items'}.`);
  }
  const bad = raw.findIndex((item) => !isWhole(item, 0, CANDIDATES - 1));
  if (bad !== -1) throw new Error(`The item at position ${bad} of your list is not a whole number from 0 to 15.`);
  const twice = raw.find((item, position) => raw.indexOf(item) !== position);
  if (twice !== undefined) {
    throw new Error(`Your list has the candidate ${twice as number} more than once. Each number from 0 to 15 must appear exactly once.`);
  }
  return raw as number[];
}

export interface RankingOptions {
  /** Fixed subkeys for tests. Real games always take new ones. */
  readonly key?: SpnKey;
  /** A fixed order of the plaintexts for tests. Real games always take a new one. */
  readonly rng?: Rng;
}

/** One fresh game for the browser Challenge. */
export function createRankingChallenge(exercise: RankingExercise, options: RankingOptions = {}): StudentGame<number[]> {
  const rounds = EXERCISE_ROUNDS[exercise];
  if (rounds === undefined) throw new Error(`unknown exercise: ${String(exercise)}`);
  const key = options.key ?? dealRoundKeys(rounds);
  // The whole codebook in a fresh random order. Every call hands out the next pairs, so no plaintext comes twice.
  const codebook: KnownPair[] = collectDistinctKnownPairs(key, SBOX, rounds, PAIR_BUDGET, options.rng ?? secureRng);
  let used = 0;

  return createBudgetedGame<number[]>({
    budget: PAIR_BUDGET,
    publicLimit: INFO_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          if (!Array.isArray(argument) || argument.length > 0) throw new Error('Call oracle.info() with nothing between the parentheses.');
          return publicInfo(rounds);
        },
      },
      known_pairs: {
        counted: true,
        // Runs first, so a wrong request or one above the budget is refused before any pair is handed out.
        cost: readCount,
        run(argument: unknown): WireValue {
          const count = readCount(argument);
          const pairs = codebook.slice(used, used + count).map((pair) => [pair.plaintext, pair.ciphertext]);
          used += count;
          return pairs;
        },
      },
    },
    parseResult: readRanking,
    judge(answer: number[]): KitJudgement {
      const nibble = finalKeyNibble(key, rounds);
      const { won, place } = evaluateRanking(nibble, answer);
      return {
        won,
        ...explainRanking(nibble, answer, used, rounds),
        record: {
          rounds,
          round_keys: [...key.subkeys.slice(0, rounds + 1)],
          final_key_nibble: nibble,
          ranking: [...answer],
          place,
          pairs_used: used,
        },
      };
    },
  });
}
