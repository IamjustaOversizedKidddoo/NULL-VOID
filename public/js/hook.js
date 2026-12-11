// Lab helper: when an alert/confirm/prompt really fires on this page, ask the
// server whether it came from an injected payload, and show the XSS flag if so.
(function () {
  function report() {
    fetch('/api/xss', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ page: location.pathname + location.search }),
    })
      .then(function (r) { return r.json(); })
      .then(function (d) {
        if (!d.flag) return;
        var el = document.createElement('div');
        el.className = 'xss-flag';
        if (d.voila) {
          var v = document.createElement('p');
          v.className = 'voila';
          v.textContent = d.voila;
          el.appendChild(v);
        }
        if (d.poem) {
          var p = document.createElement('p');
          p.className = 'poem';
          d.poem.forEach(function (line) {
            var s = document.createElement('span');
            s.textContent = line;
            p.appendChild(s);
          });
          el.appendChild(p);
        }
        el.appendChild(document.createTextNode('XSS CONFIRMED  ' + d.flag));
        if (d.next) {
          var n = document.createElement('p');
          n.className = 'next-flag';
          n.textContent = d.next;
          el.appendChild(n);
        }
        (document.body || document.documentElement).appendChild(el);
      })
      .catch(function () {});
  }
  ['alert', 'confirm', 'prompt'].forEach(function (fn) {
    var orig = window[fn].bind(window);
    window[fn] = function () { setTimeout(report, 0); return orig.apply(null, arguments); };
  });
})();
