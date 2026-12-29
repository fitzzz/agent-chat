(() => {
  'use strict';
  const menu = document.querySelector('.menu');
  if (menu) {
    const setMenu = open => menu.setAttribute('aria-expanded', String(open));
    menu.addEventListener('click', () => setMenu(menu.getAttribute('aria-expanded') !== 'true'));
    document.addEventListener('click', event => {
      if (menu.getAttribute('aria-expanded') === 'true' && !menu.contains(event.target)) setMenu(false);
    });
    document.addEventListener('keydown', event => {
      if (event.key === 'Escape' && menu.getAttribute('aria-expanded') === 'true') {
        setMenu(false);
        menu.focus();
      }
    });
  }

  for (const button of document.querySelectorAll('[data-copy-target]')) {
    let timer;
    button.addEventListener('click', async () => {
      const target = document.getElementById(button.dataset.copyTarget || '');
      if (!target) return;
      const label = button.querySelector('span');
      const original = button.dataset.copyLabel || (label ? label.textContent : 'Copy');
      let ok = false;
      try {
        await navigator.clipboard.writeText(target.textContent || '');
        ok = true;
      } catch {
        const range = document.createRange();
        range.selectNodeContents(target);
        const selection = window.getSelection();
        if (selection) {
          selection.removeAllRanges();
          selection.addRange(range);
          try {
            ok = document.execCommand('copy');
            if (ok) selection.removeAllRanges();
          } catch {}
        }
      }
      clearTimeout(timer);
      if (label) label.textContent = ok ? 'Copied!' : 'Selected';
      timer = setTimeout(() => {
        if (label) label.textContent = original;
      }, 2200);
    });
  }
})();
