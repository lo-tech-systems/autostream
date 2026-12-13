// Bottom bar placement after an iPad rotates, in the Home Screen app.
//
// Opened from the Home Screen, an iPad can keep the bottom bar laid out for
// the old orientation after it is turned: too wide, so the last button is
// off the screen, or part way up the page. Briefly taking the bar out of
// fixed positioning and putting it back makes the browser place it afresh.
// The browser only settles some time after the rotation, so this runs a few
// times. In Safari and on other browsers it does nothing.
(function () {
  if (!window.navigator.standalone) {
    return;
  }

  function relayout() {
    var nav = document.querySelector(".bottom-nav");
    if (nav) {
      nav.style.position = "absolute";
      void nav.offsetHeight;
      window.requestAnimationFrame(function () {
        nav.style.position = "";
      });
    }
    window.scrollTo(window.scrollX, window.scrollY);
  }

  function afterRotation() {
    [100, 400, 800].forEach(function (ms) {
      window.setTimeout(relayout, ms);
    });
  }

  window.addEventListener("orientationchange", afterRotation);
  window.addEventListener("resize", afterRotation);
})();
