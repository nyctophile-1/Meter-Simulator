(() => {
    const key = 'maya-theme';
    const root = document.documentElement;
    let saved;
    try { saved = localStorage.getItem(key); } catch { /* Storage may be unavailable. */ }
    root.dataset.theme = saved === 'dark' ? 'dark' : 'light';
    window.mayaTheme = {
        isDark: () => root.dataset.theme === 'dark',
        setDark: dark => {
            root.dataset.theme = dark ? 'dark' : 'light';
            try { localStorage.setItem(key, root.dataset.theme); } catch { /* Keep the current session usable. */ }
        },
        toggle: () => window.mayaTheme.setDark(!window.mayaTheme.isDark())
    };
})();
