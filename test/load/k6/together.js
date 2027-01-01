// The three flows at once, each at its own rate: the target of the whole deployment.
import { options as build } from './lib.js';

export { signin } from './signin.js';
export { refresh } from './refresh.js';
export { jwks } from './jwks.js';

export const options = build('signin', 'refresh', 'jwks');
