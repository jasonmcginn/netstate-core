// core-console: refresh each panel every 5 seconds; pause while the tab is hidden
// or while a form is being submitted. Also give every POST form a "working" state and
// block a second click until the response comes back (the page reloads on response).
(function () {
  var EVERY = 5000;
  var panels = document.querySelectorAll('[data-panel]');
  var live = document.getElementById('live');
  var stamp = document.getElementById('stamp');
  var busy = false;                     // a form submit is in flight
  function pad(n) { return (n < 10 ? '0' : '') + n; }
  function refresh() {
    if (document.hidden || busy) return;   // don't swap panels out from under an in-flight submit
    var jobs = Array.prototype.map.call(panels, function (el) {
      return fetch('/panel/' + el.dataset.panel, { headers: { 'X-Panel': '1' }, credentials: 'same-origin' })
        .then(function (r) {
          if (r.status === 401) { window.location = '/login'; throw new Error('signed out'); }
          if (!r.ok) throw new Error(r.status);
          return r.text();
        })
        .then(function (html) { el.innerHTML = html; });
    });
    Promise.all(jobs).then(function () {
      showTab(currentTab);               // the tab bar was just redrawn: mark the open tab again
      var d = new Date();
      stamp.textContent = pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds());
      live.classList.remove('stale');
    }).catch(function () { live.classList.add('stale'); });
  }
  // Section tabs. Each dashboard section is a tab; one shows at a time. The open tab is
  // kept in the address (#proposals) and remembered, so a reload or a decision returns to it.
  var panes = document.querySelectorAll('.tabpane');
  var currentTab = '';
  var tabsKey = document.body.dataset.tabsKey || 'core.tab';   // each kind of page remembers its own tab
  function hasTab(name) { return !!name && !!document.querySelector('.tabpane[data-tab="' + name + '"]'); }
  function showTab(name) {
    if (!hasTab(name)) return;
    currentTab = name;
    Array.prototype.forEach.call(panes, function (el) { el.classList.toggle('on', el.dataset.tab === name); });
    Array.prototype.forEach.call(document.querySelectorAll('[data-tab-link]'), function (a) {
      var on = a.dataset.tabLink === name;
      a.classList.toggle('on', on);
      if (on) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current');
    });
    document.body.classList.toggle('on-talk', name === 'talk');
    if (name === 'talk') {
      var pageLog = document.getElementById('page-chat-log');
      if (pageLog) pageLog.scrollTop = pageLog.scrollHeight;
    }
    try { window.localStorage.setItem(tabsKey, name); } catch (e) { /* storage may be off */ }
  }
  if (panes.length) {
    var fromHash = window.location.hash.replace('#', '');
    var saved = null;
    try { saved = window.localStorage.getItem(tabsKey); } catch (e) { /* storage may be off */ }
    document.body.classList.add('tabs-on');
    var first = document.querySelector('[data-tab-link]');
    showTab(hasTab(fromHash) ? fromHash : (hasTab(saved) ? saved : (first ? first.dataset.tabLink : panes[0].dataset.tab)));
    document.addEventListener('click', function (e) {
      var a = e.target.closest ? e.target.closest('[data-tab-link]') : null;
      if (!a) return;
      e.preventDefault();
      showTab(a.dataset.tabLink);
      if (window.history && window.history.replaceState) window.history.replaceState(null, '', '#' + a.dataset.tabLink);
    });
    window.addEventListener('hashchange', function () { showTab(window.location.hash.replace('#', '')); });
  }

  // The chat window (bottom right) is a <details>, so it opens and closes without script.
  // Script only adds comforts: reopen it after sending (the reply lands on /#chat),
  // remember whether it was open, show the newest message, and close on Escape.
  var dock = document.getElementById('chat');
  if (dock) {
    var remember = function (v) { try { window.localStorage.setItem('core.chat', v); } catch (e) { /* storage may be off */ } };
    var recalled = null;
    try { recalled = window.localStorage.getItem('core.chat'); } catch (e) { /* storage may be off */ }
    var showLatest = function () {
      var logEl = document.getElementById('dock-chat-log');
      if (logEl) logEl.scrollTop = logEl.scrollHeight;
    };
    if (window.location.hash === '#chat' || recalled === 'open') dock.open = true;
    if (dock.open) showLatest();
    dock.addEventListener('toggle', function () {
      remember(dock.open ? 'open' : 'closed');
      if (dock.open) {
        showLatest();
        var input = document.getElementById('dock-chat-input');
        if (input && !input.disabled) input.focus();
      }
    });
    document.addEventListener('keydown', function (e) { if (e.key === 'Escape' && dock.open) dock.open = false; });
  }

  setInterval(refresh, EVERY);
  document.addEventListener('visibilitychange', refresh);

  // On any POST form submit: block a second submit, disable the buttons, and show a
  // working state. The response is a redirect that reloads the page, which resets all
  // of this; a long safety timeout re-enables in case a request never returns.
  document.addEventListener('submit', function (e) {
    var form = e.target;
    if (!form || (form.getAttribute('method') || '').toLowerCase() !== 'post') return;
    if (busy) { e.preventDefault(); return; }
    busy = true;
    // A disabled button's own name and value are not sent, and the buttons are about to be
    // disabled. Where the button carries the choice (approve / deny / valid), keep it.
    var chosen = e.submitter;
    if (chosen && chosen.name) {
      var keep = document.createElement('input');
      keep.type = 'hidden'; keep.name = chosen.name; keep.value = chosen.value;
      form.appendChild(keep);
    }
    var btns = form.querySelectorAll('button, input[type=submit]');
    Array.prototype.forEach.call(btns, function (b) {
      b.dataset.label = b.textContent;
      b.disabled = true;
      if (b.getAttribute('type') !== 'button') {
        b.classList.add('busy');
        b.textContent = b.dataset.busy || 'Working...';
      }
    });
    setTimeout(function () {
      busy = false;
      Array.prototype.forEach.call(btns, function (b) {
        b.disabled = false; b.classList.remove('busy');
        if (b.dataset.label) b.textContent = b.dataset.label;
      });
    }, 135000);
  }, true);
})();
