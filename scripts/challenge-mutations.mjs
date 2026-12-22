/**
 * One deliberate mistake per entry, in the code that decides who wins the Challenge.
 * check-challenge-mutations.mjs applies them one at a time and requires the named test to fail.
 */
export const sourceFile = 'src/challenge/linear-key-ranking.ts';
export const testFile = 'src/challenge/linear-key-ranking.test.ts';

const contract = 'pins the limits and discloses the public facts and nothing else';
const fixture = 'reproduces the separately computed ciphertexts, counts and rankings';
const fresh = 'takes new subkeys and a new order of plaintexts for every game';
const distinct = 'hands out every plaintext at most once, and later calls continue where the earlier stopped';
const condition = 'wins only when the first candidate is the high nibble of the final subkey';
const explained = 'explains a win and every kind of loss in plain words';
const answers = 'stops the game on an answer that is not a ranking of the 16 candidates';
const requests = 'stops the game on a wrong request';
const limits = 'allows 256 known pairs and eight free info calls in one game';
const record = 'records the subkeys, the ranking, the place and the pairs used';

export const mutations = [
  // The win condition: the first candidate, the high nibble, the final subkey.
  { name: 'a ranking that contains the nibble anywhere wins', owner: condition,
    before: 'won: ranking[0] === nibble };',
    after: 'won: ranking.includes(nibble) };' },
  { name: 'the last candidate counts instead of the first', owner: condition,
    before: 'won: ranking[0] === nibble };',
    after: 'won: ranking[ranking.length - 1] === nibble };' },
  { name: 'the target is the low nibble of the final subkey', owner: condition,
    before: "return takeNibble(key.subkeys[rounds]!, 'high');",
    after: "return takeNibble(key.subkeys[rounds]!, 'low');" },
  { name: 'the target is the subkey before the final one', owner: condition,
    before: "return takeNibble(key.subkeys[rounds]!, 'high');",
    after: "return takeNibble(key.subkeys[rounds - 1]!, 'high');" },
  { name: 'the place is counted from 0', owner: condition,
    before: 'return { place: ranking.indexOf(nibble) + 1,',
    after: 'return { place: ranking.indexOf(nibble),' },

  // The two exercises and the cipher.
  { name: 'four rounds are played as three', owner: contract,
    before: "'four-rounds': FULL_ROUNDS }",
    after: "'four-rounds': 3 }" },
  { name: 'three rounds are played as four', owner: contract,
    before: "{ 'three-rounds': 3,",
    after: "{ 'three-rounds': 4," },
  { name: 'the ciphertexts come from one round fewer', owner: fixture,
    before: 'collectDistinctKnownPairs(key, SBOX, rounds, PAIR_BUDGET,',
    after: 'collectDistinctKnownPairs(key, SBOX, rounds - 1, PAIR_BUDGET,' },
  { name: 'the plaintext is sent in place of its ciphertext', owner: fixture,
    before: 'map((pair) => [pair.plaintext, pair.ciphertext]);',
    after: 'map((pair) => [pair.plaintext, pair.plaintext]);' },

  // What info() discloses.
  { name: 'info() shows the inverse S-box', owner: contract,
    before: 'sbox: [...SBOX.table],',
    after: 'sbox: [...SBOX.inverse],' },
  { name: 'info() shows the wiring backwards', owner: contract,
    before: 'wiring: [...getPermutation()],',
    after: 'wiring: [...getPermutation()].reverse(),' },
  { name: 'info() names a wrong block size', owner: contract,
    before: 'block_bits: 8,',
    after: 'block_bits: 16,' },
  { name: 'info() names a wrong budget', owner: contract,
    before: 'pair_budget: PAIR_BUDGET,',
    after: 'pair_budget: PAIR_BUDGET * 2,' },
  { name: 'info() names a wrong number of rounds', owner: contract,
    before: '    rounds,\n    block_bits: 8,',
    after: '    rounds: rounds + 1,\n    block_bits: 8,' },
  { name: 'info() names a wrong target', owner: contract,
    before: "export const TARGET = 'the high nibble (bits 7 to 4) of the final subkey';",
    after: "export const TARGET = 'the high nibble of the final subkey';" },

  // Fresh values in every game.
  { name: 'every game uses the same subkeys', owner: fresh,
    before: 'const key = options.key ?? dealRoundKeys(rounds);',
    after: 'const key = options.key ?? { masterKey: 0, subkeys: [1, 2, 3, 4, 5] };' },
  { name: 'the subkeys follow a fixed pattern', owner: fresh,
    before: 'subkeys: Array.from(crypto.getRandomValues(new Uint8Array(rounds + 1))) };',
    after: 'subkeys: Array.from({ length: rounds + 1 }, (_, index) => (index * 37) & 0xff) };' },
  { name: 'a game has one subkey too few', owner: fresh,
    before: 'new Uint8Array(rounds + 1)',
    after: 'new Uint8Array(rounds)' },
  { name: 'the plaintexts come in the same order in every game', owner: fresh,
    before: 'options.rng ?? secureRng);',
    after: 'options.rng ?? { next: () => 0, nextByte: () => 0 });' },

  // Pairs are distinct and counted.
  { name: 'every call starts again from the first plaintext', owner: distinct,
    before: 'codebook.slice(used, used + count)',
    after: 'codebook.slice(0, count)' },
  { name: 'the pairs used are not counted', owner: record,
    before: 'used += count;',
    after: 'used += 0;' },
  { name: 'the record keeps a different ranking', owner: record,
    before: 'ranking: [...answer],',
    after: 'ranking: [...answer].reverse(),' },
  { name: 'the record leaves out the final subkey', owner: record,
    before: 'round_keys: [...key.subkeys.slice(0, rounds + 1)],',
    after: 'round_keys: [...key.subkeys.slice(0, rounds)],' },

  // Limits.
  { name: 'one more pair than the budget is allowed', owner: limits,
    before: '    budget: PAIR_BUDGET,',
    after: '    budget: PAIR_BUDGET + 1,' },
  { name: 'the budget counts calls instead of pairs', owner: limits,
    before: '        cost: readCount,',
    after: '        cost: () => 1,' },
  { name: 'one more info call is allowed', owner: limits,
    before: 'publicLimit: INFO_LIMIT,',
    after: 'publicLimit: INFO_LIMIT + 1,' },
  { name: 'a request for more than 256 pairs is not refused as a wrong request', owner: requests,
    before: 'if (!isWhole(argument, 1, PAIR_BUDGET)) {',
    after: 'if (!isWhole(argument, 1, Number.MAX_SAFE_INTEGER)) {' },
  { name: 'a request for 0 pairs is allowed', owner: requests,
    before: 'if (!isWhole(argument, 1, PAIR_BUDGET)) {',
    after: 'if (!isWhole(argument, 0, PAIR_BUDGET)) {' },
  { name: 'info() accepts an argument', owner: requests,
    before: "if (!Array.isArray(argument) || argument.length > 0) throw new Error('Call oracle.info() with nothing between the parentheses.');",
    after: "if (argument === undefined) throw new Error('Call oracle.info() with nothing between the parentheses.');" },

  // The shape of the answer.
  { name: 'an answer that is not a list goes on to the length check', owner: answers,
    before: 'if (!Array.isArray(raw)) {',
    after: 'if (raw === null) {' },
  { name: 'a list with fewer than 16 candidates is accepted', owner: answers,
    before: 'if (raw.length !== CANDIDATES) {',
    after: 'if (raw.length > CANDIDATES) {' },
  { name: 'candidates outside 0 to 15 are accepted', owner: answers,
    before: 'const bad = raw.findIndex((item) => !isWhole(item, 0, CANDIDATES - 1));',
    after: 'const bad = raw.findIndex((item) => !isWhole(item, -1000, 1000));' },
  { name: 'a candidate may come twice', owner: answers,
    before: 'if (twice !== undefined) {',
    after: 'if (false) {' },
  { name: 'text, true and null count as whole numbers', owner: answers,
    before: 'Number.isSafeInteger(value) && (value as number) >= lowest',
    after: 'Number.isSafeInteger(Number(value)) && Number(value) >= lowest' },

  // The explanations.
  { name: 'a program without pairs gets the general reason', owner: explained,
    before: 'if (used === 0) reason =',
    after: 'if (used < 0) reason =' },
  { name: 'the four-round reason is given also without all pairs', owner: explained,
    before: 'rounds === FULL_ROUNDS && used === PAIR_BUDGET',
    after: 'rounds === FULL_ROUNDS' },
  { name: 'the explanation names the wrong subkey', owner: explained,
    before: 'The high nibble of the final subkey K${rounds + 1} was',
    after: 'The high nibble of the final subkey K${rounds} was' },
];
