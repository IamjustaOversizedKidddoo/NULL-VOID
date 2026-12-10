/* NULL//VOID — scroll + motion layer (GSAP ScrollTrigger + Lenis).
   Degrades gracefully: no libs or reduced-motion => static page, all content visible. */
(function () {
  'use strict';
  var reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  var html = document.documentElement;
  var nav = document.querySelector('.nav');
  var pin = document.getElementById('surface-pin');
  var track = document.getElementById('surface-track');

  function revealAll() {
    var els = document.querySelectorAll('[data-reveal]');
    for (var i = 0; i < els.length; i++) els[i].classList.add('in');
  }
  function setScroll(y) {
    window.__neonScroll = y;
    if (nav) nav.classList.toggle('scrolled', y > 24);
  }

  var hasGsap = (typeof gsap !== 'undefined') && (typeof ScrollTrigger !== 'undefined');

  // ---- Lenis smooth scroll (independent of GSAP) ----
  var lenis = null;
  if (typeof Lenis !== 'undefined' && !reduce) {
    try {
      lenis = new Lenis({ lerp: 0.1, wheelMultiplier: 1, anchors: true });
      lenis.on('scroll', function (e) { setScroll(e.scroll); if (hasGsap) ScrollTrigger.update(); });
    } catch (e) { lenis = null; }
  }

  // ---- Fallback path: no GSAP or reduced motion ----
  if (!hasGsap || reduce) {
    revealAll();
    if (pin) pin.classList.add('native');
    if (lenis) {
      (function raf(t) { lenis.raf(t); requestAnimationFrame(raf); })(0);
    } else {
      window.addEventListener('scroll', function () { setScroll(window.pageYOffset || 0); }, { passive: true });
    }
    return;
  }

  // ---- Full motion path ----
  gsap.registerPlugin(ScrollTrigger);
  html.classList.add('js-on');

  if (lenis) {
    gsap.ticker.add(function (t) { lenis.raf(t * 1000); });
    gsap.ticker.lagSmoothing(0);
  } else {
    ScrollTrigger.create({ start: 0, end: 'max', onUpdate: function () { setScroll(window.pageYOffset || 0); } });
  }

  // hero intro (plays on load)
  var heroItems = gsap.utils.toArray('.hero [data-reveal]');
  if (heroItems.length) {
    gsap.set(heroItems, { opacity: 0, y: 44 });
    gsap.to(heroItems, {
      opacity: 1, y: 0, duration: 0.9, ease: 'power3.out', stagger: 0.09, delay: 0.12,
      onComplete: function () { heroItems.forEach(function (el) { el.classList.add('in'); }); }
    });
  }

  // scroll reveals for everything else
  gsap.utils.toArray('[data-reveal]').forEach(function (el) {
    if (el.closest('.hero')) return;
    gsap.fromTo(el, { opacity: 0, y: 40 }, {
      opacity: 1, y: 0, duration: 0.7, ease: 'power2.out',
      scrollTrigger: { trigger: el, start: 'top 88%', once: true },
      onStart: function () { el.classList.add('in'); }
    });
  });

  // count-up stats
  gsap.utils.toArray('.stat .n').forEach(function (el) {
    var target = parseFloat(el.getAttribute('data-count')) || 0;
    var suf = el.getAttribute('data-suffix') || '';
    var obj = { v: 0 };
    ScrollTrigger.create({
      trigger: el, start: 'top 90%', once: true,
      onEnter: function () {
        gsap.to(obj, { v: target, duration: 1.1, ease: 'power3.out', onUpdate: function () { el.textContent = Math.round(obj.v) + suf; } });
      }
    });
  });

  // pinned horizontal attack-surface pan
  if (pin && track) {
    var buildPan = function () {
      var distance = track.scrollWidth - window.innerWidth + 80;
      if (distance < 60) { pin.classList.add('native'); return; }
      gsap.to(track, {
        x: -distance, ease: 'none',
        scrollTrigger: {
          trigger: pin, start: 'top 14%', end: '+=' + distance,
          pin: true, scrub: 1, anticipatePin: 1, invalidateOnRefresh: true
        }
      });
    };
    buildPan();
  }

  window.addEventListener('load', function () { ScrollTrigger.refresh(); });
})();
