// Loaded in <head> without defer, so it runs before the first paint. When the page may carry an
// application's branding (a login transaction or a sign-out page), it hides the page until
// branding.js has applied that brand, so the default look never flashes. branding.js reveals the
// page as soon as it knows; the timer reveals it anyway if branding is slow or fails.
// It also asks for the branding right away, in parallel, instead of waiting for the deferred
// scripts: branding.js picks these answers up from window.brandingEarly.
(function () {
    var root = document.documentElement;
    var path = location.pathname;
    var transaction = new URLSearchParams(location.search).get('transaction_id');
    var branded = transaction !== null
        || /\/logout$/.test(path) || /\/logged-out\.html$/.test(path);
    if (window.fetch && document.currentScript) {
        var base = new URL('../', document.currentScript.src);
        var early = {
            deployment: fetch(new URL('assets/branding.json', base), { credentials: 'omit', cache: 'no-cache' })
        };
        if (transaction) {
            early.app = fetch(new URL('login/branding?transaction_id=' + encodeURIComponent(transaction), base),
                { credentials: 'same-origin', cache: 'no-store' });
        }
        // branding.js handles failures; these only keep the console free of unhandled rejections.
        Object.keys(early).forEach(function (key) { early[key].catch(function () {}); });
        window.brandingEarly = early;
    }
    if (!branded) return;
    root.classList.add('brand-wait');
    window.setTimeout(function () { root.classList.remove('brand-wait'); }, 3000);
})();
