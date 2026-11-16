import { expect, test } from '@playwright/test';
import { ISSUER } from '../../support/platform/auth';

// Every hosted page a person can reach without a session and that carries a POST form.
// The form is sent the way a browser sends it when no script takes over (a plain navigation):
// that request carries whatever Origin and Referer the page's own policies produce, which is
// exactly what unit tests with a mock client never reproduce. The server may answer with a
// redirect or an error page of its own (a form sent without its script may lack the CSRF
// token), but never with the CORS filter's refusal.
const pages = ['login.html', 'recover.html', 'invitation.html', 'device.html'];

for (const name of pages) {
  test(`el formulario de ${name} enviado por el navegador no lo rechaza el filtro CORS`, async ({
    page,
    context,
  }) => {
    page.setDefaultTimeout(15_000);
    await page.goto(`${ISSUER}/${name}`);
    const forms = await page.locator('form[method="post" i]').count();
    test.skip(forms === 0, `${name} no tiene formularios POST`);

    for (let index = 0; index < forms; index++) {
      // A tab per form: the answer to a submit is a redirect that must not race the next visit.
      const tab = await context.newPage();
      tab.setDefaultTimeout(15_000);
      await tab.goto(`${ISSUER}/${name}`);
      const origins: (string | undefined)[] = [];
      tab.on('request', (request) => {
        if (request.method() === 'POST' && request.isNavigationRequest())
          origins.push(request.headers()['origin']);
      });
      await Promise.all([
        tab.waitForResponse((candidate) => candidate.request().method() === 'POST'),
        // HTMLFormElement.prototype.submit skips validation and submit handlers on purpose.
        tab.evaluate(
          (position) =>
            HTMLFormElement.prototype.submit.call(
              document.querySelectorAll('form[method="post" i]')[position],
            ),
          index,
        ),
      ]);
      // A redirect has no body to read; the page it leads to is checked once it has loaded.
      await tab.waitForLoadState('load');
      const shown = await tab.locator('body').innerText();
      expect(shown, `${name} formulario ${index}`).not.toContain('Invalid CORS request');
      // A page that makes the browser hide its origin would be refused: catch it at the source.
      expect(origins, `${name} formulario ${index}`).toHaveLength(1);
      expect(origins, `${name} formulario ${index}`).not.toContain('null');
      await tab.close();
    }
  });
}
