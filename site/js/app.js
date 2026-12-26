/* Provenra landing: theme toggle, scroll reveals, counters, the benchmark bars,
   the vulnerability-class grid, and the hero scan animation (investigate -> prove).
   No dependencies, no network. */
(function () {
  'use strict';

  var reduced = matchMedia('(prefers-reduced-motion: reduce)');
  var $ = function (id) { return document.getElementById(id); };
  var sleep = function (ms) { return new Promise(function (r) { setTimeout(r, ms); }); };

  /* ---- Theme toggle (shared with any sibling page) */
  $('theme').addEventListener('click', function () {
    var t = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light';
    document.documentElement.dataset.theme = t;
    try { localStorage.setItem('provenra-theme', t); } catch (e) {}
  });

  /* ---- Vulnerability-class grid (name + CWE), mapped from the engine's taxonomy */
  var CLASSES = [
    ['SQL injection', 'CWE-89'], ['Cross-site scripting', 'CWE-79'],
    ['Command injection', 'CWE-78'], ['Code injection', 'CWE-94'],
    ['Template injection (SSTI)', 'CWE-1336'], ['Path traversal', 'CWE-22'],
    ['File inclusion', 'CWE-98'], ['Open redirect', 'CWE-601'],
    ['Server-side request forgery', 'CWE-918'], ['Insecure direct object ref', 'CWE-639'],
    ['Insecure deserialization', 'CWE-502'], ['XML external entity', 'CWE-611'],
    ['LLM prompt injection', 'CWE-1427'], ['Secret sent to an LLM', 'CWE-201']
  ];
  (function fillClasses() {
    var g = $('classGrid');
    if (!g) return;
    CLASSES.forEach(function (c, i) {
      var card = document.createElement('div');
      card.className = 'classCard reveal';
      card.style.setProperty('--d', (i % 4) * 60 + 'ms');
      var n = document.createElement('div'); n.className = 'name'; n.textContent = c[0];
      var w = document.createElement('div'); w.className = 'cwe'; w.textContent = c[1];
      card.appendChild(n); card.appendChild(w); g.appendChild(card);
    });
  })();

  /* ---- Counters */
  function countUp(node) {
    var to = Number(node.dataset.count);
    var suffix = node.dataset.suffix || '';
    if (!to || reduced.matches) { node.textContent = to + suffix; return; }
    var start = performance.now();
    (function frame(now) {
      var t = Math.min(1, (now - start) / 900);
      node.textContent = Math.round(to * (1 - Math.pow(1 - t, 3))) + suffix;
      if (t < 1) requestAnimationFrame(frame);
    })(start);
  }

  /* ---- Benchmark bars fill when the card scrolls in */
  function fillBars(root) {
    root.querySelectorAll('.barFill').forEach(function (b) {
      b.style.width = reduced.matches ? b.dataset.w + '%' : '';
      if (!reduced.matches) requestAnimationFrame(function () { b.style.width = b.dataset.w + '%'; });
    });
  }

  /* ---- Scroll reveals */
  function reveal() {
    var items = document.querySelectorAll('.reveal');
    if (reduced.matches || !('IntersectionObserver' in window)) {
      items.forEach(function (i) {
        i.classList.add('in');
        i.querySelectorAll('[data-count]').forEach(countUp);
        if (i.querySelector('.barFill')) fillBars(i);
      });
      return;
    }
    var obs = new IntersectionObserver(function (entries) {
      entries.forEach(function (e) {
        if (!e.isIntersecting) return;
        e.target.classList.add('in');
        e.target.querySelectorAll('[data-count]').forEach(countUp);
        if (e.target.querySelector('.barFill')) fillBars(e.target);
        obs.unobserve(e.target);
      });
    }, { threshold: 0.18 });
    items.forEach(function (i) { obs.observe(i); });
  }

  /* ---- Hero scan animation ------------------------------------------------- */
  var scene = $('scanScene');

  function state(id, s) { var n = $(id); if (n) n.dataset.state = s; }
  function lit(id, on) { var e = $(id); if (e) e.classList.toggle('lit', !!on); }
  function cap(step, text, ok) {
    $('scanStep').textContent = step;
    $('scanStep').classList.toggle('ok', !!ok);
    $('scanText').textContent = text;
  }
  function show(id, on) { var n = $(id); if (n) n.style.opacity = on ? 1 : 0; }

  function movePayload(x0, x1, ms) {
    return new Promise(function (resolve) {
      var p = $('payload');
      var start = performance.now();
      (function frame(now) {
        var t = Math.min(1, (now - start) / ms);
        p.setAttribute('cx', (x0 + (x1 - x0) * t).toFixed(1));
        if (t < 1) requestAnimationFrame(frame); else resolve();
      })(start);
    });
  }

  function resetScene() {
    ['nSource', 'nHandler', 'nSink', 'nOracle'].forEach(function (n) { state(n, ''); });
    lit('e1', false); lit('e2', false); lit('e3', false);
    var p = $('payload'); p.setAttribute('cx', 93); show('payload', false);
    show('payloadLabel', false); show('verdictStamp', false);
    cap('SCAN', 'A request parameter flows toward a database query.');
  }

  /* pause between beats, but hold while the stage is off-screen or the tab is hidden;
     if reduced-motion turns on mid-run, bail out to the final frame. */
  var onScreen = true, waiters = [];
  var running = function () { return onScreen && !document.hidden; };
  var wake = function () { if (running()) { waiters.forEach(function (r) { r(); }); waiters = []; } };
  if ('IntersectionObserver' in window && scene) {
    new IntersectionObserver(function (es) { onScreen = es[0].isIntersecting; wake(); }).observe(scene);
  }
  document.addEventListener('visibilitychange', wake);
  var STOP = {};
  function beat(ms) {
    return sleep(ms).then(function () {
      return new Promise(function (resolve) {
        (function check() { running() ? resolve() : waiters.push(check); })();
      });
    }).then(function () { if (reduced.matches) throw STOP; });
  }

  function finalFrame() {
    state('nSource', 'proven'); state('nHandler', 'proven');
    state('nSink', 'proven'); state('nOracle', 'proven');
    lit('e1', true); lit('e2', true); lit('e3', true);
    show('payload', false); show('verdictStamp', true);
    cap('VERDICT', 'CONFIRMED: SQL injection — with replayable proof.', true);
  }

  var playing = false;
  async function play() {
    if (playing) return;
    playing = true;
    try {
      if (reduced.matches) throw STOP;
      for (;;) {
        resetScene();
        await beat(1100);
        state('nSource', 'active'); show('payloadLabel', true); show('payload', true);
        cap('01 · TRACE', "Untrusted input enters at GET /?q=");
        await beat(950);
        lit('e1', true); await movePayload(93, 300, 650);
        state('nHandler', 'active');
        cap('01 · TRACE', 'Taint follows it through handler().');
        await beat(900);
        lit('e2', true); await movePayload(300, 507, 650);
        show('payload', false); state('nSink', 'hit');
        cap('02 · EXPLOIT', 'A search-based payload reaches db.query() unsanitised.');
        await beat(1050);
        lit('e3', true); state('nOracle', 'active');
        cap('03 · PROVE', "Provenra replays  ' OR 1=1 --  on a live target.");
        await beat(1100);
        state('nSink', 'proven'); state('nOracle', 'proven'); show('verdictStamp', true);
        cap('VERDICT', 'CONFIRMED: SQL injection — with replayable proof.', true);
        await beat(2600);
      }
    } catch (e) {
      if (e !== STOP) throw e;
      finalFrame();
    } finally {
      playing = false;
    }
  }
  reduced.addEventListener('change', function () { if (!reduced.matches) play(); });

  reveal();
  if (scene) play();
})();
