// Deployment branding remains separate from protocol and authentication state.
const brandingBase = new URL('../', document.currentScript.src);
fetch(new URL('assets/branding.json', brandingBase), { credentials: 'omit', cache: 'no-store' })
    .then(response => response.ok ? response.json() : Promise.reject())
    .then(brand => {
        if (typeof brand.name !== 'string' || !brand.name.trim() || brand.name.length > 128) return;
        document.querySelectorAll('.brand-name').forEach(element => { element.textContent = brand.name; });
        if (typeof brand.logo !== 'string') return;
        const logo = new URL(brand.logo, brandingBase);
        if (logo.origin !== brandingBase.origin || !logo.pathname.startsWith(brandingBase.pathname)
            || logo.username || logo.password || logo.hash) return;
        document.querySelectorAll('.brand img').forEach(element => {
            element.src = logo.href;
            element.alt = brand.name;
        });
    }).catch(() => { /* Retain the bundled branding when the override is unavailable. */ });

// P2.2: per-application branding of the running login transaction. Text goes in via textContent,
// the logo is a data: image the server already validated, and the colour a #rrggbb value.
(function () {
    const transaction = new URLSearchParams(location.search).get('transaction_id');
    if (!transaction) return;
    fetch(new URL('login/branding?transaction_id=' + encodeURIComponent(transaction), brandingBase),
        { credentials: 'same-origin', cache: 'no-store' })
        .then(response => response.ok ? response.json() : Promise.reject())
        .then(brand => {
            if (typeof brand.title === 'string' && brand.title.length <= 80) {
                document.querySelectorAll('.brand-name').forEach(element => { element.textContent = brand.title; });
            }
            if (typeof window.i18nDefault === 'function') window.i18nDefault(brand.lang);
            if (typeof brand.color === 'string' && /^#[0-9a-f]{6}$/i.test(brand.color)) {
                document.documentElement.style.setProperty('--accent', brand.color);
                document.documentElement.style.setProperty('--accent-hover', brand.color);
            }
            if (typeof brand.logo === 'string' && /^data:image\/(png|jpeg|webp);base64,[A-Za-z0-9+/]+={0,2}$/.test(brand.logo)) {
                document.querySelectorAll('.brand img').forEach(element => { element.src = brand.logo; });
            }
            if (typeof brand.message === 'string' && brand.message.length <= 280) {
                const note = document.createElement('p');
                note.className = 'brand-message';
                note.textContent = brand.message;
                const form = document.querySelector('form');
                if (form && form.parentNode) form.parentNode.insertBefore(note, form);
            }
        }).catch(() => { /* Keep the default look when branding is unavailable. */ });
})();
