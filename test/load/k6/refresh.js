// Refresh: POST /v1/sessions/refresh with the refresh cookie (SDD §9.3).
import http from 'k6/http';
import { check } from 'k6';
import { SharedArray } from 'k6/data';
import { address, options as build, origin, report, share, target } from './lib.js';

const sessions = new SharedArray('sessions', () => JSON.parse(open('/data/sessions.json')));

export const options = build('refresh');

const cookie = '__Secure-auth1_rt';

// The newest refresh token of each of this virtual user's sessions. Nobody else uses them, and a
// virtual user sends one request at a time, so a rotated token is never sent again: one sent past the
// grace window would end its session (I-3).
let mine;

export function refresh() {
  mine = mine || share(sessions);
  const token = mine.shift();
  if (!token) {
    check(null, { 'has a session left': () => false });
    return;
  }
  const res = http.post(`${target()}/v1/sessions/refresh`, null, {
    headers: { Cookie: `${cookie}=${token}`, Origin: origin, 'X-Forwarded-For': address('refresh') },
    jar: new http.CookieJar(), // the cookie is the one above, and only that
    timeout: '10s',
  });
  const next = res.cookies[cookie] && res.cookies[cookie][0].value;
  const ok = check(res, {
    refreshed: (r) => {
      if (r.status !== 200 || !next || next === token) return false;
      try {
        return /^[\w-]+\.[\w-]+\.[\w-]+$/.test(r.json('access_token'));
      } catch (_) {
        return false;
      }
    },
  });
  if (!ok) report('refresh', res);
  if (ok) mine.push(next);
  // Refused before anything was stored: the token is still the newest. After any other failure, such as
  // an answer that was lost, nobody can tell, so the session is given up.
  else if (res.status === 429 || res.status === 503) mine.push(token);
}
