(() => {
  const sidebar = document.querySelector('.sidebar details');
  const outline = document.querySelector('.outline details');
  function adapt(details, width) {
    if (!details) return;
    const narrow = matchMedia('(max-width: ' + width + 'px)');
    const update = () => { details.open = !narrow.matches; };
    update();
    narrow.addEventListener('change', update);
    details.addEventListener('click', event => {
      if (narrow.matches && event.target.closest('a')) details.open = false;
    });
  }
  adapt(sidebar, 840);
  adapt(outline, 1150);

  function reveal(link, container) {
    const box = container.getBoundingClientRect();
    const row = link.getBoundingClientRect();
    if (row.top < box.top || row.bottom > box.bottom) {
      container.scrollTop += row.top - box.top - box.height / 3;
    }
  }
  const current = sidebar?.querySelector('[aria-current]');
  if (current && sidebar.open) reveal(current, sidebar.parentElement);

  if (outline) {
    const entries = [...outline.querySelectorAll('a')].map(link => ({
      link, heading: document.getElementById(decodeURIComponent(link.hash.slice(1))),
    })).filter(entry => entry.heading);
    let active;
    const update = () => {
      const threshold = document.querySelector('.topbar').offsetHeight + 48;
      const next = entries.findLast(entry => entry.heading.getBoundingClientRect().top <= threshold)?.link;
      if (next === active) return;
      active?.removeAttribute('aria-current');
      active = next;
      if (active) {
        active.setAttribute('aria-current', 'location');
        if (outline.open) reveal(active, outline.parentElement);
      }
    };
    update();
    window.addEventListener('scroll', update, { passive: true });
  }

  // Allow keyboard scrolling only where the current viewport clips content.
  const overflow = new ResizeObserver(entries => {
    for (const { target } of entries) {
      if (target.scrollWidth > target.clientWidth) target.tabIndex = 0;
      else target.removeAttribute('tabindex');
    }
  });
  document.querySelectorAll('.prose pre > code, .prose table').forEach(el => overflow.observe(el));

  if (!navigator.clipboard?.writeText) return;
  for (const code of document.querySelectorAll('pre > code, .install code')) {
    if (code.dataset.lang === 'plain' || code.textContent.startsWith('$ ')) continue;
    const parent = code.parentElement;
    const block = parent.matches('pre') ? document.createElement('div') : parent;
    if (block !== parent) {
      block.className = 'code-block';
      parent.before(block);
      block.append(parent);
    }
    const button = document.createElement('button');
    button.className = 'copy';
    button.type = 'button';
    button.title = 'Copy code';
    button.setAttribute('aria-label', button.title);
    let reset;
    button.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(code.textContent.trimEnd());
        button.dataset.status = 'Copied';
      } catch {
        button.dataset.status = 'Copy unavailable';
      }
      button.setAttribute('aria-label', button.dataset.status);
      clearTimeout(reset);
      reset = setTimeout(() => {
        delete button.dataset.status;
        button.setAttribute('aria-label', button.title);
      }, 1800);
    });
    block.append(button);
  }
})();
