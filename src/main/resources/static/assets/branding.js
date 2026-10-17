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
