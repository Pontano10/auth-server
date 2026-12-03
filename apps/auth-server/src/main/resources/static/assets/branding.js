// Deployment branding remains separate from protocol and authentication state.
const brandingBase = new URL('../', document.currentScript.src);
// brand-wait.js (in <head>) has usually asked for both brandings already; otherwise ask now.
const brandingEarly = window.brandingEarly || {};
const deploymentBranding = (brandingEarly.deployment
    || fetch(new URL('assets/branding.json', brandingBase), { credentials: 'omit', cache: 'no-cache' }))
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
    // brand-wait.js keeps the page hidden until the brand is on it; this shows it again.
    const reveal = () => document.documentElement.classList.remove('brand-wait');
    const transaction = new URLSearchParams(location.search).get('transaction_id');
    // The sign-out pages ask for the app the server remembered when an id_token_hint proved it.
    const signOut = document.body !== null && document.body.dataset.branding === 'logout';
    if (!transaction && !signOut) { reveal(); return; }
    const source = transaction ? 'login/branding?transaction_id=' + encodeURIComponent(transaction) : 'logout/branding';
    // After the deployment branding, so the application's title and logo are the ones that stay.
    // Both requests are already on their way in parallel; only the order in which they apply is kept.
    const request = transaction && brandingEarly.app ? brandingEarly.app
        : fetch(new URL(source, brandingBase), { credentials: 'same-origin', cache: 'no-store' });
    request.catch(() => { /* Handled below, after the deployment branding. */ });
    deploymentBranding.then(() => request)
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
            // Colours: the app's palette for the theme in use (light or dark) and its accent colour. Each one is
            // applied only when the page still reads on it, and everything is redone when the theme changes.
            const root = document.documentElement;
            const hex = /^#[0-9a-f]{6}$/i;
            const luminance = colour => {
                const channel = offset => {
                    const value = parseInt(colour.substr(offset, 2), 16) / 255;
                    return value <= 0.03928 ? value / 12.92 : Math.pow((value + 0.055) / 1.055, 2.4);
                };
                return 0.2126 * channel(1) + 0.7152 * channel(3) + 0.0722 * channel(5);
            };
            const contrast = (a, b) => {
                const x = luminance(a);
                const y = luminance(b);
                return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05);
            };
            const managed = ['--bg', '--surface', '--surface-2', '--border', '--border-strong', '--brand-band',
                '--accent', '--accent-hover', '--accent-fg', '--accent-soft', '--link'];
            const scheme = window.matchMedia('(prefers-color-scheme: dark)');
            const paint = () => {
                managed.forEach(name => root.style.removeProperty(name));
                const palette = brand.palette && typeof brand.palette === 'object' ? brand.palette : {};
                const colours = palette[scheme.matches ? 'dark' : 'light'] || {};
                const pick = key => typeof colours[key] === 'string' && hex.test(colours[key]) ? colours[key] : null;
                const themed = name => getComputedStyle(root).getPropertyValue(name).trim();
                const text = themed('--text');
                const muted = themed('--muted');
                // Backgrounds only when the page's text and secondary text keep 4.5:1 on them (WCAG 1.4.3).
                [['background', '--bg'], ['surface', '--surface'], ['surfaceAlt', '--surface-2']].forEach(([key, name]) => {
                    const colour = pick(key);
                    if (colour && hex.test(text) && hex.test(muted)
                        && contrast(text, colour) >= 4.5 && contrast(muted, colour) >= 4.5) root.style.setProperty(name, colour);
                });
                [['border', '--border'], ['borderStrong', '--border-strong']].forEach(([key, name]) => {
                    if (pick(key)) root.style.setProperty(name, pick(key));
                });
                // The band under the logo always has white text.
                if (pick('band') && contrast('#ffffff', pick('band')) >= 4.5) root.style.setProperty('--brand-band', pick('band'));
                const surface = themed('--surface');
                const surfaceAlt = themed('--surface-2');
                const defaultAccent = themed('--accent');
                const base = pick('accent') || (typeof brand.color === 'string' && hex.test(brand.color) ? brand.color : null);
                let accent = null;
                if (base) {
                    // Buttons and focus rings need 3:1 against the page (WCAG 1.4.11). A dark brand colour on the dark
                    // theme (or a very pale one on the light theme) is mixed towards white (or black) until it reaches it.
                    accent = base;
                    if (hex.test(surface)) {
                        const target = luminance(surface) < 0.179 ? 255 : 0;
                        const mix = (weight) => '#' + [1, 3, 5].map(offset => {
                            const value = parseInt(base.substr(offset, 2), 16);
                            return Math.round(value + (target - value) * weight).toString(16).padStart(2, '0');
                        }).join('');
                        for (let weight = 0.05; weight <= 1 && contrast(accent, surface) < 3; weight += 0.05) {
                            accent = mix(weight);
                        }
                    }
                    const hover = pick('accentHover');
                    root.style.setProperty('--accent', accent);
                    root.style.setProperty('--accent-hover', hover && hex.test(surface) && contrast(hover, surface) >= 3 ? hover : accent);
                    // Button text stays readable on any brand colour, in the light and dark themes.
                    root.style.setProperty('--accent-fg', luminance(accent) > 0.179 ? '#101a16' : '#ffffff');
                    // Soft tint behind accent-coloured text: only when that text still reads on it.
                    if (pick('accentSoft') && contrast(accent, pick('accentSoft')) >= 4.5) root.style.setProperty('--accent-soft', pick('accentSoft'));
                }
                // Links read on the card and on the footer (4.5:1); otherwise the accent, or else the default colour.
                const readable = colour => hex.test(surface) && hex.test(surfaceAlt)
                    && contrast(colour, surface) >= 4.5 && contrast(colour, surfaceAlt) >= 4.5;
                if (pick('link') && readable(pick('link'))) root.style.setProperty('--link', pick('link'));
                else if (accent && !readable(accent) && hex.test(defaultAccent)) root.style.setProperty('--link', defaultAccent);
            };
            paint();
            scheme.addEventListener('change', paint);
            if (typeof brand.footer === 'string' && brand.footer.trim() && brand.footer.length <= 80) {
                document.querySelectorAll('.footer > span:first-child').forEach(element => { element.textContent = brand.footer; });
            }
            if (typeof brand.logo === 'string' && /^data:image\/(png|jpeg|webp);base64,[A-Za-z0-9+/]+={0,2}$/.test(brand.logo)) {
                document.querySelectorAll('.brand img').forEach(element => { element.src = brand.logo; });
                // The tab icon too: the application's logo instead of the server's.
                let icons = document.querySelectorAll('link[rel~="icon"]');
                if (icons.length === 0) {
                    const icon = document.createElement('link');
                    icon.rel = 'icon';
                    document.head.appendChild(icon);
                    icons = [icon];
                }
                icons.forEach(icon => {
                    icon.removeAttribute('type');
                    icon.removeAttribute('sizes');
                    icon.href = brand.logo;
                });
            }
            // The message invites to sign in: it belongs to the login pages, not to the sign-out ones.
            if (!signOut && typeof message === 'string' && message.length <= 280) {
                const note = document.createElement('p');
                note.className = 'brand-message';
                note.textContent = message;
                const form = document.querySelector('form');
                if (form && form.parentNode) form.parentNode.insertBefore(note, form);
            }
            reveal();
        }).catch(() => { reveal(); /* Keep the default look when branding is unavailable. */ });
})();
