// Load test for the sign-in SLOs. Every iteration runs the real ceremony:
// options -> sign the challenge -> verify -> sign out.
//
//   CEREMONY_LIMIT_PER_MINUTE=1000000 docker compose up -d
//   docker compose --profile load run --rm k6
import http from 'k6/http';
import { check } from 'k6';
import { Rate } from 'k6/metrics';
import { createPasskey, getAssertion } from './webauthn.js';

const BASE = __ENV.BASE_URL || 'http://localhost:8080';
const ORIGIN = __ENV.ORIGIN || 'http://localhost:8080';
const USERS = Number(__ENV.USERS || 50);
const RATE = Number(__ENV.RATE || 20);
const DURATION = __ENV.DURATION || '5m';

const loginSuccess = new Rate('login_success');

export const options = {
  setupTimeout: '5m',
  scenarios: {
    sign_in: {
      executor: 'constant-arrival-rate',
      rate: RATE,
      timeUnit: '1s',
      duration: DURATION,
      preAllocatedVUs: Math.max(20, RATE * 2),
      maxVUs: RATE * 10,
    },
  },
  thresholds: {
    // The two SLOs, measured from the client's side.
    login_success: ['rate>=0.995'],
    'http_req_duration{name:login_verify}': ['p(95)<300'],
  },
  summaryTrendStats: ['avg', 'p(50)', 'p(95)', 'p(99)', 'max'],
};

// The session cookie is Secure (__Host-), which k6's cookie jar refuses over plain HTTP,
// so cookies are carried by hand, exactly as a browser on http://localhost would.
class Browser {
  constructor() {
    this.cookies = {};
  }

  request(method, path, body, name) {
    const headers = { 'Content-Type': 'application/json', Accept: 'application/json' };
    const cookie = Object.entries(this.cookies).map(([k, v]) => `${k}=${v}`).join('; ');
    if (cookie) headers.Cookie = cookie;
    if (this.cookies['XSRF-TOKEN']) headers['X-XSRF-TOKEN'] = this.cookies['XSRF-TOKEN'];
    const res = http.request(method, `${BASE}${path}`, body === undefined ? null : JSON.stringify(body), {
      headers,
      jar: new http.CookieJar(),
      tags: { name },
    });
    for (const [name, values] of Object.entries(res.cookies)) {
      const cookie = values[values.length - 1];
      if (cookie.max_age < 0 || cookie.value === '') delete this.cookies[name];
      else this.cookies[name] = cookie.value;
    }
    return res;
  }
}

export async function setup() {
  const keys = [];
  for (let i = 0; i < USERS; i++) {
    const browser = new Browser();
    browser.request('GET', '/api/session', undefined, 'session');
    const options = browser.request('POST', '/api/webauthn/register/options', { accountLabel: `load-${i}` }, 'register_options');
    if (options.status !== 200) throw new Error(`register/options returned ${options.status}: is the ceremony rate limit raised?`);
    const passkey = await createPasskey(options.json().publicKey, ORIGIN);
    const verify = browser.request('POST', '/api/webauthn/register/verify', { credential: passkey.credential }, 'register_verify');
    if (verify.status !== 200) throw new Error(`register/verify returned ${verify.status}: ${verify.body}`);
    keys.push(passkey.key);
  }
  return { keys };
}

export default async function (data) {
  const key = data.keys[Math.floor(Math.random() * data.keys.length)];
  const browser = new Browser();
  browser.request('GET', '/api/session', undefined, 'session');

  const options = browser.request('POST', '/api/webauthn/login/options', undefined, 'login_options');
  if (!check(options, { 'options 200': (r) => r.status === 200 })) {
    if (__ENV.DEBUG) console.warn(`options ${options.status} ${options.body}`);
    loginSuccess.add(false);
    return;
  }
  const credential = await getAssertion(options.json().publicKey, ORIGIN, key);
  const verify = browser.request('POST', '/api/webauthn/login/verify', { credential, timeZone: 'Europe/Berlin' }, 'login_verify');
  const ok = check(verify, { 'verify 204': (r) => r.status === 204 });
  if (!ok && __ENV.DEBUG) console.warn(`verify ${verify.status} ${verify.body}`);
  loginSuccess.add(ok);

  if (ok) browser.request('POST', '/api/auth/logout', undefined, 'logout');
}

export function handleSummary(data) {
  const name = __ENV.RESULT_NAME || 'latest';
  return {
    [`/results/${name}.json`]: JSON.stringify(data, null, 2),
    stdout: textSummary(data),
  };
}

function textSummary(data) {
  const m = data.metrics;
  const verify = m['http_req_duration{name:login_verify}'];
  const lines = [
    '',
    `sign-ins attempted : ${m.login_success ? m.login_success.values.passes + m.login_success.values.fails : 0}`,
    `sign-in success    : ${m.login_success ? (m.login_success.values.rate * 100).toFixed(3) : 'n/a'} %   (SLO >= 99.5 %)`,
    verify ? `verify latency     : p50 ${verify.values['p(50)'].toFixed(1)} ms, p95 ${verify.values['p(95)'].toFixed(1)} ms, p99 ${verify.values['p(99)'].toFixed(1)} ms, max ${verify.values.max.toFixed(1)} ms   (SLO p95 < 300 ms)` : '',
    `thresholds         : ${Object.entries(m).filter(([, v]) => v.thresholds).map(([k, v]) => `${k} ${Object.values(v.thresholds).every((t) => t.ok) ? 'PASS' : 'FAIL'}`).join(', ')}`,
    '',
  ];
  return lines.join('\n');
}
