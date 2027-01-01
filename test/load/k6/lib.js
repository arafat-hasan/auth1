// What the three flows share: the settings that "test/load run" gives in the environment, the client
// addresses, and the scenarios with their thresholds.
import { Counter } from 'k6/metrics';
import exec from 'k6/execution';

const number = (name, fallback) => Number(__ENV[name] || fallback);

// The replicas, which share the requests evenly, as behind a Service.
const replicas = (__ENV.URLS || 'http://auth1:8080').split(',');

export const origin = __ENV.ORIGIN || 'http://localhost:3000';

// In an overload more sign-ins come than the slots can take: a 503 is then a right answer, if it comes
// promptly, within promptly milliseconds.
export const overload = __ENV.OVERLOAD === '1';
export const promptly = number('PROMPT_MS', 3000);

// Without latency limits (the smoke run) the answers and the dropped iterations still count.
const limited = __ENV.LATENCY !== 'off';
const duration = number('DURATION', 60); // seconds

// A wrong answer by what it was, so that a failed run says why.
const wrong = new Counter('wrong_answers');

// The flows. p95 is the limit of SDD §5 in milliseconds, rate the target for the whole deployment in
// requests a second. users is how many requests can be under way at once; with more, iterations are
// dropped. block is where the addresses of the flow's clients begin.
const flows = {
  signin: { p95: 500, rate: number('SIGNIN_RATE', 20), users: number('SIGNIN_USERS', 100), block: 0 },
  refresh: { p95: 300, rate: number('REFRESH_RATE', 200), users: number('REFRESH_USERS', 400), block: 1 << 16 },
  jwks: { p95: 200, rate: number('JWKS_RATE', 200), users: number('JWKS_USERS', 400), block: 3 << 15 },
};

// target is the replica that the running iteration asks.
export const target = () => replicas[exec.scenario.iterationInTest % replicas.length];

// address is a client address for the running iteration. Each request has one of its own, out of the
// 2^16 (sign-in) and 2^15 (the others) addresses of a block of 198.18.0.0/15, the range for benchmarks
// (RFC 2544). So the per-IP limits keep their defaults and still cost what they cost in production.
export function address(flow) {
  const size = flow === 'signin' ? 1 << 16 : 1 << 15;
  const n = flows[flow].block + (exec.scenario.iterationInTest % size);
  return `198.${18 + (n >> 16)}.${(n >> 8) & 255}.${n & 255}`;
}

// options are the k6 options to run the flows named, all at once.
//
// constant-arrival-rate starts a request when its time has come, whether or not the earlier ones were
// answered, so a slow server cannot lower its own load. What no virtual user is free to send is a dropped
// iteration, and fails the run, as does a wrong answer.
export function options(...names) {
  const scenarios = {};
  const thresholds = {};
  for (const name of names) {
    const flow = flows[name];
    scenarios[name] = {
      executor: 'constant-arrival-rate',
      exec: name,
      rate: Math.round(flow.rate * 60),
      timeUnit: '60s', // so that a rate need not be whole
      duration: `${duration}s`,
      // All from the start: starting one during the run would take time from the others.
      preAllocatedVUs: flow.users,
      maxVUs: flow.users,
      gracefulStop: '15s',
    };
    const here = `{scenario:${name}}`;
    thresholds[`http_req_duration${here}`] = [limited && !overload ? `p(95)<${flow.p95}` : 'max>=0'];
    thresholds[`checks${here}`] = ['rate==1'];
    thresholds[`dropped_iterations${here}`] = ['count==0'];
    // Every other threshold holds when nothing was sent.
    thresholds[`http_reqs${here}`] = [`count>=${Math.floor(flow.rate * duration * 0.99)}`];
  }
  if (overload) {
    // The two kinds of answer apart; always true, since k6 reports only what a threshold names.
    thresholds['http_req_duration{scenario:signin,status:200}'] = ['max>=0'];
    thresholds['http_req_duration{scenario:signin,status:503}'] = ['max>=0'];
  }
  return {
    scenarios,
    thresholds,
    summaryTrendStats: ['min', 'med', 'avg', 'p(90)', 'p(95)', 'p(99)', 'max', 'count'],
    userAgent: 'auth1-load',
  };
}

// share returns the part of all that is this virtual user's alone. Every virtual user of the run has an
// equal part, also those of the other flows, which leave theirs unused.
export function share(all) {
  const each = Math.floor(all.length / exec.instance.vusInitialized);
  const first = (exec.vu.idInTest - 1) * each;
  return Array.from({ length: each }, (_, i) => all[first + i]);
}

// report counts a wrong answer and logs the first of each virtual user, without anything secret: the
// status and the problem's code.
let reported = false;
export function report(flow, res) {
  let code = res.error_code ? `k6 ${res.error_code}` : 'body';
  try {
    code = res.json('code') || code;
  } catch (_) {
    // no JSON
  }
  wrong.add(1, { flow, answer: `${res.status} ${code}` });
  if (!reported) {
    reported = true;
    console.error(`${flow}: ${res.status} ${code} after ${Math.round(res.timings.duration)} ms`);
  }
}
