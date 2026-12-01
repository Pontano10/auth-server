import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { JSDOM } from 'jsdom';

const root = new URL('../../apps/auth-server/src/main/resources/static/', import.meta.url);
const html = await readFile(new URL('invitation.html', root), 'utf8');
const script = await readFile(new URL('assets/invitation.js', root), 'utf8');
const credential = '00000000-0000-4000-8000-000000000001.' + 'A'.repeat(43);

test('invitation loads separate login and profile names without putting proof in the URL', async () => {
  const dom = new JSDOM(html, {
    url: 'https://auth.test/auth-server/invitation.html#' + credential,
    runScripts: 'outside-only',
  });
  try {
    const { window } = dom;
    Object.defineProperty(window.document, 'currentScript', {
      value: { src: 'https://auth.test/auth-server/assets/invitation.js' },
    });
    const requests = [];
    window.fetch = async (url, options) => {
      requests.push({ url: String(url), ...options });
      return { ok: true, json: async () => String(url).endsWith('/invitation/options')
        ? { username: 'persona.prueba', displayName: 'Persona Apellidos' } : {} };
    };
    window.eval(script);
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(window.document.querySelector('#invitationUsername').value, 'persona.prueba');
    assert.equal(window.document.querySelector('#invitationDisplayName').value, 'Persona Apellidos');
    assert.equal(window.location.hash, '');
    const request = requests.find((r) => r.url.endsWith('/invitation/options'));
    assert.equal(request.method, 'POST');
    assert.equal(request.body.get('credential'), credential);
    assert.ok(requests.every((r) => !r.url.includes(credential)));
  } finally {
    dom.window.close();
  }
});

test('an invitation for an address with an account offers to accept the access, never a new account', async () => {
  const dom = new JSDOM(html, {
    url: 'https://auth.test/auth-server/invitation.html#' + credential,
    runScripts: 'outside-only',
  });
  try {
    const { window } = dom;
    Object.defineProperty(window.document, 'currentScript', {
      value: { src: 'https://auth.test/auth-server/assets/invitation.js' },
    });
    const requests = [];
    window.fetch = async (url, options) => {
      requests.push({ url: String(url), ...options });
      if (String(url).endsWith('/invitation/options'))
        return { ok: true, status: 200, json: async () => ({ username: null, displayName: null, existing: true }) };
      if (String(url).endsWith('/invitation/join'))
        return { ok: true, status: 200, json: async () => ({ outcome: 'joined' }) };
      return { ok: true, status: 200, json: async () => ({}) };
    };
    window.eval(script);
    await new Promise((resolve) => setImmediate(resolve));
    const create = window.document.querySelector('#acceptInvitation');
    const join = window.document.querySelector('#joinInvitation');
    assert.equal(create.hidden, true);
    assert.equal(join.hidden, false);
    assert.equal(window.document.querySelector('#invitationTitle').textContent, 'Aceptar el acceso');
    join.dispatchEvent(new window.Event('submit', { cancelable: true }));
    await new Promise((resolve) => setTimeout(resolve, 80));
    const request = requests.find((r) => r.url.endsWith('/invitation/join'));
    assert.equal(request.method, 'POST');
    assert.equal(request.body.get('credential'), credential);
    assert.equal(request.body.has('newPwd'), false);
    assert.ok(requests.every((r) => !r.url.includes(credential)));
    assert.equal(join.hidden, true);
    assert.match(window.document.querySelector('#invitationMessage').textContent, /Acceso aceptado/);
  } finally {
    dom.window.close();
  }
});
