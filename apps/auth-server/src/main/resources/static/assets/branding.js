// Deployment branding remains separate from protocol and authentication state.
const brandingBase = new URL('../', document.currentScript.src);
const deploymentBranding = fetch(new URL('assets/branding.json', brandingBase), { credentials: 'omit', cache: 'no-store' })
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
    // After the deployment branding, so the application's title and logo are the ones that stay.
    deploymentBranding.then(() => fetch(new URL('login/branding?transaction_id=' + encodeURIComponent(transaction), brandingBase),
        { credentials: 'same-origin', cache: 'no-store' }))
        .then(response => response.ok ? response.json() : Promise.reject())
        .then(brand => {
            // The application's default language first: if it reloads the page, nothing is painted twice.
            if (typeof window.i18nDefault === 'function' && window.i18nDefault(brand.lang) === true) return;
            // Title and message in the language shown, when the application wrote them for it.
            const own = brand.texts && typeof brand.texts === 'object'
                && Object.prototype.hasOwnProperty.call(brand.texts, window.i18nLang) ? brand.texts[window.i18nLang] : null;
            const pick = (field) => own && typeof own[field] === 'string' ? own[field] : brand[field];
            const title = pick('title');
            const message = pick('message');
            if (typeof title === 'string' && title.length <= 80) {
                document.querySelectorAll('.brand-name').forEach(element => { element.textContent = title; });
                if (title.trim() && document.title.indexOf(title) < 0) document.title = document.title + ' · ' + title;
            }
            if (typeof brand.color === 'string' && /^#[0-9a-f]{6}$/i.test(brand.color)) {
                const root = document.documentElement;
                const luminance = colour => {
                    const channel = offset => {
                        const value = parseInt(colour.substr(offset, 2), 16) / 255;
                        return value <= 0.03928 ? value / 12.92 : Math.pow((value + 0.055) / 1.055, 2.4);
                    };
                    return 0.2126 * channel(1) + 0.7152 * channel(3) + 0.0722 * channel(5);
                };
                const contrast = (a, b) => (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
                const theme = getComputedStyle(root);
                const defaultAccent = theme.getPropertyValue('--accent').trim();
                const surface = theme.getPropertyValue('--surface').trim();
                // Buttons and focus rings need 3:1 against the page (WCAG 1.4.11). A dark brand colour on the dark
                // theme (or a very pale one on the light theme) is mixed towards white (or black) until it reaches it.
                let accent = brand.color;
                if (/^#[0-9a-f]{6}$/i.test(surface)) {
                    const surfaceLuminance = luminance(surface);
                    const target = surfaceLuminance < 0.179 ? 255 : 0;
                    const mix = (weight) => '#' + [1, 3, 5].map(offset => {
                        const value = parseInt(brand.color.substr(offset, 2), 16);
                        return Math.round(value + (target - value) * weight).toString(16).padStart(2, '0');
                    }).join('');
                    for (let weight = 0.05; weight <= 1 && contrast(luminance(accent), surfaceLuminance) < 3; weight += 0.05) {
                        accent = mix(weight);
                    }
                }
                const brandLuminance = luminance(accent);
                root.style.setProperty('--accent', accent);
                root.style.setProperty('--accent-hover', accent);
                // Button text stays readable on any brand colour, in the light and dark themes.
                root.style.setProperty('--accent-fg', brandLuminance > 0.179 ? '#101a16' : '#ffffff');
                // Links keep the default colour when the brand colour would not read on the page.
                if (/^#[0-9a-f]{6}$/i.test(surface) && /^#[0-9a-f]{6}$/i.test(defaultAccent)
                    && contrast(brandLuminance, luminance(surface)) < 4.5) {
                    root.style.setProperty('--link', defaultAccent);
                }
            }
            if (typeof brand.logo === 'string' && /^data:image\/(png|jpeg|webp);base64,[A-Za-z0-9+/]+={0,2}$/.test(brand.logo)) {
                document.querySelectorAll('.brand img').forEach(element => { element.src = brand.logo; });
            }
            if (typeof message === 'string' && message.length <= 280) {
                const note = document.createElement('p');
                note.className = 'brand-message';
                note.textContent = message;
                const form = document.querySelector('form');
                if (form && form.parentNode) form.parentNode.insertBefore(note, form);
            }
        }).catch(() => { /* Keep the default look when branding is unavailable. */ });
})();
