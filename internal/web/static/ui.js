// UltraPanel TailAdmin-inspired UI enhancements (CSP-safe, HTMX-compatible).
(() => {
  const THEME_KEY = 'up-theme';
  const root = document.documentElement;

  const preferredTheme = () => {
    try {
      const saved = localStorage.getItem(THEME_KEY);
      if (saved === 'light' || saved === 'dark') return saved;
    } catch { /* storage blocked */ }
    return window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches
      ? 'dark'
      : 'light';
  };

  const applyTheme = (theme) => {
    root.dataset.theme = theme;
    document.querySelectorAll('[data-theme-toggle]').forEach((btn) => {
      const isDark = theme === 'dark';
      btn.setAttribute('aria-pressed', String(isDark));
      btn.setAttribute('title', isDark ? 'Switch to light mode' : 'Switch to dark mode');
      const label = btn.querySelector('[data-theme-label]');
      if (label) label.textContent = isDark ? 'Dark' : 'Light';
    });
  };

  applyTheme(preferredTheme());

  const closeMobileSidebar = () => {
    document.body.classList.remove('sidebar-open');
    document.querySelectorAll('[data-sidebar-toggle]').forEach((b) => b.setAttribute('aria-expanded', 'false'));
  };

  const filterNav = (query) => {
    const q = (query || '').trim().toLowerCase();
    document.querySelectorAll('.sidebar .nav-group').forEach((group) => {
      let visibleCount = 0;
      group.querySelectorAll('a').forEach((link) => {
        const match = !q || (link.textContent || '').toLowerCase().includes(q);
        link.hidden = !match;
        if (match) visibleCount += 1;
      });
      group.hidden = visibleCount === 0;
    });
  };

  document.addEventListener('click', (event) => {
    const themeBtn = event.target.closest('[data-theme-toggle]');
    if (themeBtn) {
      const next = root.dataset.theme === 'dark' ? 'light' : 'dark';
      try {
        localStorage.setItem(THEME_KEY, next);
      } catch { /* ignore */ }
      applyTheme(next);
      return;
    }

    const sideBtn = event.target.closest('[data-sidebar-toggle]');
    if (sideBtn) {
      if (window.innerWidth <= 960) {
        const open = document.body.classList.toggle('sidebar-open');
        sideBtn.setAttribute('aria-expanded', String(open));
      } else {
        const collapsed = document.body.classList.toggle('sidebar-collapsed');
        sideBtn.setAttribute('aria-expanded', String(!collapsed));
      }
      return;
    }

    if (event.target.closest('[data-sidebar-backdrop]')) {
      closeMobileSidebar();
      return;
    }

    if (window.innerWidth <= 960 && event.target.closest('.sidebar a')) {
      closeMobileSidebar();
    }
  });

  const filterAppsCatalog = () => {
    const search = document.querySelector('[data-app-search]');
    const cat = document.querySelector('[data-app-cat]');
    if (!search && !cat) return;
    const q = (search ? search.value : '').trim().toLowerCase();
    const chosenCat = (cat ? cat.value : '').trim().toLowerCase();
    document.querySelectorAll('[data-app-row]').forEach((row) => {
      const text = (row.dataset.appText || row.textContent || '').toLowerCase();
      const rowCat = (row.dataset.appCategory || '').toLowerCase();
      const matchText = !q || text.includes(q);
      const matchCat = !chosenCat || chosenCat === 'all' || rowCat === chosenCat;
      row.hidden = !(matchText && matchCat);
    });
  };

  document.addEventListener('input', (event) => {
    const search = event.target.closest('[data-nav-search]');
    if (search) {
      filterNav(search.value);
      return;
    }
    if (event.target.closest('[data-app-search]')) {
      filterAppsCatalog();
    }
  });

  document.addEventListener('change', (event) => {
    if (event.target.closest('[data-app-cat]')) {
      filterAppsCatalog();
    }
  });

  document.addEventListener('keydown', (event) => {
    if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
      const input = document.querySelector('[data-nav-search]');
      if (input) {
        event.preventDefault();
        input.focus();
        input.select();
      }
      return;
    }
    if (event.key === 'Escape') {
      const search = document.querySelector('[data-nav-search]');
      if (search && document.activeElement === search && search.value) {
        search.value = '';
        filterNav('');
        return;
      }
      closeMobileSidebar();
    }
  });

  // Preserve theme and reset mobile drawer/search after HTMX swaps.
  document.addEventListener('htmx:afterSettle', () => {
    applyTheme(preferredTheme());
    closeMobileSidebar();
    const search = document.querySelector('[data-nav-search]');
    if (search && search.value) {
      filterNav(search.value);
    }
  });
})();
