/* Clickjacking guard. GitHub Pages cannot send X-Frame-Options or a CSP
   frame-ancestors header, so the app refuses to render inside another site's frame. */
(function () {
  if (window.top === window.self) return;
  document.documentElement.style.display = 'none';
  try { window.top.location.replace(window.self.location.href); } catch (e) { /* cross-origin top: stay hidden */ }
})();
