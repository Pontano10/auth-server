// Applies the saved mode and theme before the first paint (same rules as ThemeService).
// It is a file, not an inline script, because the Content-Security-Policy only allows 'self'.
(function () {
  var mode = null;
  var theme = null;
  try {
    mode = localStorage.getItem('portal.mode');
    theme = localStorage.getItem('portal.theme');
  } catch (e) {
    /* Storage blocked: the system preference decides. */
  }
  var dark =
    mode === 'dark' ||
    (mode !== 'light' && window.matchMedia('(prefers-color-scheme: dark)').matches);
  document.documentElement.dataset.mode = dark ? 'dark' : 'light';
  if (theme && /^[a-z]+$/.test(theme)) document.documentElement.dataset.theme = theme;
})();
