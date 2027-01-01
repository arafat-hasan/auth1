// Sign-in with a password: POST /v1/sessions, one hash each (SDD §9.1).
import http from 'k6/http';
import { check } from 'k6';
import { SharedArray } from 'k6/data';
import exec from 'k6/execution';
import { address, options as build, origin, overload, promptly, report, target } from './lib.js';

const accounts = new SharedArray('accounts', () => JSON.parse(open('/data/accounts.json')));

export const options = build('signin');

const json = (res, path) => {
  try {
    return res.json(path);
  } catch (_) {
    return undefined;
  }
};

const signedIn = (res) =>
  res.status === 200 &&
  /^[\w-]+\.[\w-]+\.[\w-]+$/.test(json(res, 'access_token') || '') &&
  json(res, 'account_status') === 'active' &&
  !!res.cookies['__Secure-auth1_rt'];

const refused = (res) =>
  res.status === 503 &&
  json(res, 'code') === 'UNAVAILABLE' &&
  Number(res.headers['Retry-After']) >= 1 &&
  res.timings.duration < promptly;

const checks = overload
  ? { 'signed in, or refused promptly': (res) => signedIn(res) || refused(res) }
  : { 'signed in': signedIn };

export function signin() {
  const account = accounts[exec.scenario.iterationInTest % accounts.length];
  const res = http.post(
    `${target()}/v1/sessions`,
    JSON.stringify({
      client_id: 'web',
      identifier: { type: 'email', value: account.email },
      password: account.password,
    }),
    {
      headers: { 'Content-Type': 'application/json', Origin: origin, 'X-Forwarded-For': address('signin') },
      // A jar of its own, so a new browser. With the virtual user's, the refresh cookie of its last
      // sign-in would come along, and the sign-in would end that session (SDD D-12).
      jar: new http.CookieJar(),
      timeout: '20s',
    },
  );
  if (!check(res, checks)) report('signin', res);
}
