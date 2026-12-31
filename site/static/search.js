// The form falls back to repository search without JavaScript or a local index.
(() => {
  const form = document.getElementById('search-form');
  const input = document.getElementById('search-input');
  const panel = document.getElementById('search-results');
  const status = document.getElementById('search-status');
  let index, timer;
  let generation = 0;

  function load() {
    return index ??= fetch(form.dataset.base + '/search_index.en.json')
      .then(response => {
        if (!response.ok) throw Error(response.status);
        return response.json();
      })
      .then(pages => pages.filter(page => page.body).map(page => ({
        ...page,
        titleKey: page.title.toLowerCase(),
        summary: page.description.toLowerCase(),
        text: page.body.toLowerCase(),
      })));
  }

  function close() {
    generation++;
    clearTimeout(timer);
    panel.hidden = true;
    status.textContent = '';
  }

  function fallback(message) {
    const p = document.createElement('p');
    const link = document.createElement('a');
    const url = new URL(form.action);
    url.searchParams.set('q', input.value.trim());
    link.href = url;
    link.textContent = 'Search GitHub';
    p.append(message + ' ', link);
    panel.append(p);
    status.textContent = message;
  }

  function matches(pages, query) {
    const terms = query.split(/\s+/);
    const results = [];
    for (const page of pages) {
      // Preserve punctuation in CLI flags, API names and manifest fields.
      let score = page.titleKey === query ? 100 : 0;
      for (const term of terms) {
        if (page.titleKey.includes(term)) score += 12;
        else if (page.summary.includes(term)) score += 6;
        else if (page.text.includes(term)) score += 1;
        else { score = 0; break; }
      }
      if (!score) continue;
      const phrase = page.text.includes(query) || page.summary.includes(query);
      results.push({ page, score: score + (phrase ? 4 : 0) });
    }
    return results.sort((a, b) => b.score - a.score).slice(0, 8);
  }

  function resultLink(page, query) {
    const link = document.createElement('a');
    link.href = page.url;
    const title = document.createElement('strong');
    title.textContent = page.title;
    link.append(title);
    const term = page.text.includes(query) ? query : query.split(/\s+/)[0];
    const hit = page.text.indexOf(term);
    if (hit < 0 || page.summary.includes(query) || page.titleKey.includes(query)) {
      link.append(page.description);
    } else {
      const start = Math.max(0, hit - 48);
      const mark = document.createElement('mark');
      mark.textContent = page.body.slice(hit, hit + term.length);
      link.append((start ? '…' : '') + page.body.slice(start, hit), mark,
        page.body.slice(hit + term.length, hit + term.length + 90) + '…');
    }
    return link;
  }

  const term = () => input.value.trim().toLowerCase();
  function search(openFirst = false) {
    close();
    const current = generation;
    const query = term();
    if (query.length < 2) return;
    timer = setTimeout(async () => {
      status.textContent = 'Searching documentation…';
      const pages = await load().catch(() => { index = null; });
      if (current !== generation || document.activeElement !== input) return;
      panel.replaceChildren();
      if (!pages) fallback('Local search is unavailable.');
      else {
        const results = matches(pages, query);
        if (!results.length) fallback('No matching guides.');
        else if (openFirst) return location.assign(results[0].page.url);
        else {
          panel.append(...results.map(({ page }) => resultLink(page, query)));
          status.textContent = results.length + (results.length === 1 ? ' matching guide.' : ' matching guides.') +
            ' Use the arrow keys to navigate.';
        }
      }
      panel.hidden = false;
    }, openFirst ? 0 : 100);
  }

  input.addEventListener('input', () => search());
  input.addEventListener('focus', () => search());
  // Enter can arrive before the first index download finishes.
  form.addEventListener('submit', e => {
    e.preventDefault();
    search(true);
  });
  form.addEventListener('focusout', e => { if (!form.contains(e.relatedTarget)) close(); });
  form.addEventListener('keydown', e => {
    if (e.key === 'Escape') {
      e.preventDefault();
      input.focus();
      close();
    }
    if (panel.hidden) return;
    const links = [...panel.querySelectorAll('a')];
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      const direction = e.key === 'ArrowDown' ? 1 : -1;
      const current = links.indexOf(e.target);
      const next = current === -1 && direction === -1 ? links.length - 1 : current + direction;
      (links[next] || input).focus();
    }
  });
  document.addEventListener('keydown', e => {
    if (e.key !== '/' || e.metaKey || e.ctrlKey || e.altKey ||
        e.target.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(e.target.tagName)) return;
    e.preventDefault();
    input.focus();
    input.select();
  });
})();
