import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import fourRoundsSolution from '../python/solutions/four_rounds.py?raw';
import threeRoundsSolution from '../python/solutions/three_rounds.py?raw';
import fourRoundsStarter from '../python/starters/four_rounds.py?raw';
import threeRoundsStarter from '../python/starters/three_rounds.py?raw';
import { createRankingChallenge, INFO_LIMIT, PAIR_BUDGET } from './challenge/linear-key-ranking';

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return []; }';

const ANSWER = 'Return a list of the 16 numbers 0 to 15, each exactly once. The most likely value of the key nibble comes first.';

const api = (finalKey: string): string =>
  `def recover(oracle) -> list[int]. oracle.known_pairs(count) takes a whole number count from 1 to ${PAIR_BUDGET} and returns count new pairs [plaintext, ciphertext] of whole numbers from 0 to 255. One game allows ${PAIR_BUDGET} pairs in total, and no plaintext comes twice. oracle.info() returns the S-box, the wiring (bit i moves to bit wiring[i]), the number of rounds, the target and the budget. The target is the high nibble of ${finalKey}, bits 7 to 4.`;

const BUDGET = `${PAIR_BUDGET} known pairs per game, which is every plaintext of this cipher. One call can take many pairs. oracle.info() is free, and you may call it up to ${INFO_LIMIT} times. You return one ranking per game.`;

const MATSUI = {
  href: 'https://doi.org/10.1007/3-540-48285-7_33',
  label: 'Matsui, Linear Cryptanalysis Method for DES Cipher (EUROCRYPT 1993): the attack that this exercise repeats',
};

const METRIC = {
  kind: 'recovery' as const,
  explanation:
    'Success is the share of fresh games in which the first value of your ranking was the real key nibble. The result is about the 8-bit toy cipher of this lab. It says nothing about DES or any other real cipher.',
};

export const threeRounds: StudentExercise<number[]> = {
  id: 'matsui-three-rounds',
  label: 'Three rounds: rank the key nibble from known pairs',
  description:
    'The cipher of the first exhibit, with three rounds. Take known pairs, count how often a biased relation holds under each guess of the key nibble, and rank the 16 guesses.',
  inputHint: ANSWER,
  apiHint: api('the final subkey K4'),
  metric: METRIC,
  card: {
    construction:
      'The toy cipher of exhibit 3 with three rounds. Round r XORs the subkey Kr, runs the Heys S-box on both 4-bit halves and moves the bits with the wiring. The last round has no wiring, and the final subkey K4 is XORed at the end. In this game the four subkeys K1 to K4 are independent random bytes. The exhibits make them from one 16-bit key, but a program could simply try all 65,536 of those keys.',
    game:
      'Ask for as many known pairs as you want, up to 256. Return all 16 values of the high nibble of K4, the most likely first. The relation of the first exhibit, P3 ⊕ P0 = U7 ⊕ U6, has bias 1/8. P3 is bit 3 of the plaintext. U is the input of the last S-box layer, which exhibit 3 marks as the attack target, and U7 is its bit 7. You get the high half of U back from a ciphertext when you guess the key nibble.',
    budget: BUDGET,
    predict:
      'Matsui’s formula Φ(2|ε|√N) gives the chance that one counter shows the bias. Exhibit 7 shows it solved for N. Φ is the normal distribution function, statistics.NormalDist().cdf in Python. Predict the success rate for 16, 64 and 256 pairs with ε = 1/8. Then measure all three.',
    notes: [
      'The key decides whether the relation holds more or less often than half the time. So rank the guesses by the distance of their count from one half, in either direction.',
      'The formula is about one counter. You rank 16 counters, and a wrong one can come out on top by chance.',
    ],
    links: [MATSUI],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: threeRoundsStarter, apiHint: api('the final subkey K4') },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: threeRoundsSolution,
    title: 'Undo the last round under each guess, and count',
    prediction:
      'With all 256 pairs, every fresh game is won. This was counted for every possible set of subkeys. The same program with the zero-bias relation P0 = U4 loses every game. With 64 pairs it wins only about 4 games in 10, although the formula gives 98%.',
    explanation:
      'For each guess g, the program computes the high half of U from the high half of each ciphertext: it XORs g and runs the S-box backwards. For the right guess this is the real U, and the relation holds for 5/8 or for 3/8 of all plaintexts. For a wrong guess this U is wrong, and the count usually stays nearer to one half. The program ranks the guesses by the distance of the count from one half. With all 256 plaintexts the right guess is always 32 away from 128, and no wrong guess gets that far.\n\nWith fewer pairs the counts are noisy. Matsui’s formula Φ(2|ε|√N) gives the chance that one counter shows the bias with the right sign. The attack must also beat 15 wrong counters, so it needs more pairs than the formula suggests. On this 8-bit block other methods can also find the nibble, and the game allows them. Counting is the method that Matsui used against DES, where trying all keys was too slow.',
  },
  createGame: () => createRankingChallenge('three-rounds'),
};

export const fourRounds: StudentExercise<number[]> = {
  id: 'matsui-four-rounds',
  label: 'Four rounds: the full cipher',
  description:
    'The same task on the full cipher with four rounds. A relation must now cross three rounds, and its bias is much smaller. Predict how often the counting still wins, and then measure it.',
  inputHint: ANSWER,
  apiHint: api('the final subkey K5'),
  metric: METRIC,
  card: {
    construction:
      'The same toy cipher with four rounds, the full cipher of this lab. The five subkeys K1 to K5 are independent random bytes.',
    game:
      'Return all 16 values of the high nibble of K5, the most likely first. For four rounds the first exhibit shows the relation P7 ⊕ P3 = U6. Its trail has bias −9/256. The sign does not matter, because you rank by the distance from one half.',
    budget: BUDGET,
    predict:
      'Matsui’s rule says that the number of pairs you need grows with 1/ε². How much larger is that number for bias 9/256 than for bias 1/8? Can 256 pairs be enough?',
    notes: [
      'Exhibit 5 shows that the bias of one trail is only an estimate. For one key several trails add up, so the real bias of your relation changes from key to key.',
    ],
    links: [MATSUI],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: fourRoundsStarter, apiHint: api('the final subkey K5') },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: fourRoundsSolution,
    title: 'The same counting, one round more',
    prediction:
      'About 34.5% of fresh games are won with all 256 pairs. This was counted exactly over all subkeys. For one counter, Matsui’s formula gives 87%.',
    explanation:
      'The program is the three-round solution with the four-round relation. The bias of its trail is 9/256 instead of 1/8, so Matsui’s rule asks for about 13 times as many pairs. This cipher has only 256 plaintexts. So the right guess often does not stand out, and a wrong guess comes first in about two games of three.\n\nOne more round is the defence that this lab shows: each round makes the bias smaller and the need for data larger. On this 8-bit block other methods can still find the nibble, so the full cipher is not safe either. It only shows why ciphers have many rounds.',
  },
  createGame: () => createRankingChallenge('four-rounds'),
};

const QUICK_REFERENCE =
  'In this lab, <code>recover(oracle)</code> returns a list of the 16 numbers 0 to 15, each exactly once, with the most likely value of the key nibble first. <code>sorted(range(16), key=...)</code> makes such a list.';

export function mountMatsuiChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [threeRounds, fourRounds],
    kind: 'Recover',
    level: 'Advanced',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Write Matsui’s attack yourself: rank the 16 guesses for one key nibble from known plaintexts, and measure how many pairs it needs.',
    intro:
      'In the first exhibit the page counts for you. Here you write the counting yourself in Python. Your program asks for known plaintexts with their ciphertexts, chooses how many it uses, and ranks the 16 possible values of one key nibble. Then you compare your measured success rate with Matsui’s formula, and you try the full cipher with four rounds.',
    rules: `Every game makes new subkeys. Your program may take up to ${PAIR_BUDGET} known pairs, which is every plaintext of this 8-bit cipher. It returns a ranking of all 16 values of the high nibble of the final subkey. You win a game when the first value of your ranking is right. A program that only guesses wins 1 game in 16. An exception, a wrong request, more than ${PAIR_BUDGET} pairs, a wrong return type or a timeout stops the run as an error. It is never counted as a win.`,
    runtimeHint:
      'Every game starts your program again from the beginning, with new subkeys. Your Python runs inside this page, in a separate worker. A program that needs more than 4 seconds for one game is stopped, and the next run starts clean.',
    traceHint: 'This shows the oracle calls of the last game and the pairs that your program received.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Before you run anything, compute Matsui’s formula Φ(2|ε|√N) with ε = 1/8 for N = 16, 64 and 256 pairs.',
        'Write the attack for three rounds. Measure it with 100 games for each of these numbers of pairs. Write down each success rate and its interval.',
        'Compare your measurements with the formula and with exhibit 7. Explain why the formula promises too much when you rank 16 guesses.',
        'Replace your relation with P0 = U4, the relation of the “Bad relation” button in the first exhibit, and measure again with all 256 pairs. Explain the result.',
        'Run your attack on four rounds with the relation P7 ⊕ P3 = U6. Predict the success rate first, and then measure it.',
      ],
      handIn: 'Hand in your program, your table of predicted and measured success rates, and your explanations for steps 3 and 4.',
    },
    defaultTrials: 10,
    // A measured success rate needs many games: 100 games give an interval of about ±10 percentage points.
    maxTrials: 100,
    pythonKit: { href: 'matsui-line-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'matsui-line-challenge.json',
    onMount: (mounted) => {
      // The shared quick reference says that recover() returns bytes. In this lab it returns a list of 16 numbers.
      for (const item of mounted.querySelectorAll('#student-python-reference li')) {
        const text = item.textContent ?? '';
        if (text.includes('return annotation')) item.innerHTML = QUICK_REFERENCE;
        else if (text.includes('byte format on the card')) item.remove();
      }
      // The section and the box inside it carry the same name. A screen reader needs two different names.
      const printed = mounted.querySelector('#student-output');
      printed?.removeAttribute('aria-labelledby');
      printed?.setAttribute('aria-label', 'Printed text');
    },
  });
}
