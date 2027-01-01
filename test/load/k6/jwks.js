// The JWKS: GET /.well-known/jwks.json, as every service that validates tokens reads it.
import http from 'k6/http';
import { check } from 'k6';
import { address, options as build, report, target } from './lib.js';

export const options = build('jwks');

export function jwks() {
  const res = http.get(`${target()}/.well-known/jwks.json`, {
    headers: { 'X-Forwarded-For': address('jwks') },
    timeout: '10s',
  });
  const ok = check(res, {
    'has keys': (r) => {
      if (r.status !== 200) return false;
      try {
        const keys = r.json('keys');
        return keys.length > 0 && keys.every((k) => k.kid && k.use === 'sig');
      } catch (_) {
        return false;
      }
    },
  });
  if (!ok) report('jwks', res);
}
