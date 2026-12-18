/* Rusty theme motion — vanilla, ~2 KB, no dependencies, no CDN.
   Progressive enhancement only: without this file (or with reduced
   motion) every word is already visible. It adds three things:
   scroll reveals, gentle hero parallax, and a sticky-header state
   with a reading-progress rule on article pages. */
(function () {
  'use strict';
  var reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  /* Sticky header state + reading progress (cheap, runs either way
     for the header shadow; progress is a transform, not motion). */
  var header = document.querySelector('.site-header');
  var progress = document.querySelector('.read-progress');
  var article = document.querySelector('.prose .content');
  var ticking = false;

  function onScroll() {
    if (ticking) return;
    ticking = true;
    requestAnimationFrame(function () {
      ticking = false;
      var y = window.scrollY || 0;
      if (header) header.classList.toggle('is-scrolled', y > 24);
      if (progress && article) {
        var r = article.getBoundingClientRect();
        var total = r.height - window.innerHeight;
        var done = total > 0 ? Math.min(1, Math.max(0, -r.top / total)) : 0;
        progress.style.transform = 'scaleX(' + done + ')';
      }
      parallax();
    });
  }

  /* Parallax: elements opt in with data-parallax="<speed>".
     Offset is relative to the element's own centre, clamped, and
     applied as a transform so layout never moves. */
  var layers = reduced ? [] :
    Array.prototype.slice.call(document.querySelectorAll('[data-parallax]'));
  function parallax() {
    if (!layers.length) return;
    var mid = window.innerHeight / 2;
    layers.forEach(function (el) {
      var r = el.getBoundingClientRect();
      if (r.bottom < -80 || r.top > window.innerHeight + 80) return;
      var speed = parseFloat(el.getAttribute('data-parallax')) || 0;
      var offset = (r.top + r.height / 2 - mid) * speed;
      offset = Math.max(-46, Math.min(46, offset));
      var scale = el.getAttribute('data-scale');
      el.style.transform = 'translateY(' + offset.toFixed(1) + 'px)' +
        (scale ? ' scale(' + scale + ')' : '');
    });
  }

  window.addEventListener('scroll', onScroll, { passive: true });
  window.addEventListener('resize', onScroll, { passive: true });
  onScroll();

  /* Reveals: only hide things when we can reliably show them again.
     .js-anim is the switch the CSS keys off; a safety timer reveals
     anything the observer somehow missed, so content can never be
     stranded invisible. */
  if (reduced || !('IntersectionObserver' in window)) return;
  var items = document.querySelectorAll('[data-reveal]');
  if (!items.length) return;
  document.documentElement.classList.add('js-anim');
  items.forEach(function (el, i) {
    el.style.setProperty('--d', (i % 3) * 90 + 'ms');
  });
  var io = new IntersectionObserver(function (entries) {
    entries.forEach(function (entry) {
      if (entry.isIntersecting) {
        entry.target.classList.add('is-in');
        io.unobserve(entry.target);
      }
    });
  }, { rootMargin: '0px 0px -8% 0px', threshold: 0.08 });
  items.forEach(function (el) { io.observe(el); });
  setTimeout(function () {
    items.forEach(function (el) { el.classList.add('is-in'); });
  }, 3000);
})();
