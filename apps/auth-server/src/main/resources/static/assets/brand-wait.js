// Loaded in <head> without defer, so it runs before the first paint. When the page may carry an
// application's branding (a login transaction or a sign-out page), it hides the page until
// branding.js has applied that brand, so the default look never flashes. branding.js reveals the
// page as soon as it knows; the timer reveals it anyway if branding is slow or fails.
(function () {
    var root = document.documentElement;
    var path = location.pathname;
    var branded = new URLSearchParams(location.search).has('transaction_id')
        || /\/logout$/.test(path) || /\/logged-out\.html$/.test(path);
    if (!branded) return;
    root.classList.add('brand-wait');
    window.setTimeout(function () { root.classList.remove('brand-wait'); }, 3000);
})();
