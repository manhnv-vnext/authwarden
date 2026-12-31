import { AUTH_WORD, HARMLESS_NAME } from './jsGuards.js';

/** Middlewares and filters of well-known packages, by the class they are */
const KNOWN = [
  [/^CodeIgniter\\Shield\\Filters\\(?:SessionAuth|TokenAuth|HmacAuth|ChainAuth|JWTAuth|GroupFilter|PermissionFilter)$/, 'checked'],
  [/^Myth\\Auth\\Filters\\(?:LoginFilter|RoleFilter|PermissionFilter)$/, 'checked'],
  [/^Mezzio\\Authentication\\AuthenticationMiddleware$/, 'checked'],
  [/^Middlewares\\(?:BasicAuthentication|DigestAuthentication)$/, 'checked'],
  [/^(?:Slim|CodeIgniter|Zeuxisoo|RKA|Odan|Selective|Psr|Mezzio|Laminas|think\\(?:middleware|cors|trace))\\/, 'open']
];

/** What a class whose code is not in the project does, by its full name */
export function outsideGuard(full) {
  const known = KNOWN.find(([re]) => re.test(full || ''));
  if (known) return { state: known[1] };
  const name = (full || '').split('\\').pop();
  return AUTH_WORD.test(name) && !HARMLESS_NAME.test(name) && !/csrf|cors/i.test(name) ? { state: 'partly', why: 'its code is not in this project' } : { state: 'open' };
}
export const worst = (a, b) => { const order = ['unprotected', 'unknown', 'protected']; return order.indexOf(a.auth) <= order.indexOf(b.auth) ? a : b; };
