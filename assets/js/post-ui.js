/*
 * 글 상세 UX
 * 1) 코드 블록: 언어 라벨 + 복사 버튼
 * 2) 우측 TOC: 현재 읽는 절 하이라이트 (scroll spy)
 * 3) 읽기 진행률 바
 */
(function () {
  // ---- 3) reading progress ----
  var bar = document.getElementById("read-progress");
  if (bar) {
    var tick = false;
    var setGutter = function () {
      var h = document.documentElement;
      h.style.setProperty("--sb-gutter", (window.innerWidth - h.clientWidth) + "px");
    };
    setGutter();
    window.addEventListener("resize", setGutter);
    var update = function () {
      var h = document.documentElement;
      var max = h.scrollHeight - h.clientHeight;
      bar.style.transform = "scaleX(" + (max > 0 ? Math.min(1, h.scrollTop / max) : 0) + ")";
      tick = false;
    };
    window.addEventListener("scroll", function () {
      if (!tick) { tick = true; requestAnimationFrame(update); }
    }, { passive: true });
    update();
  }

  // ---- 1) code copy ----
  document.querySelectorAll(".content__body .highlight").forEach(function (box) {
    var code = box.querySelector("code");
    if (!code) return;

    // 상단 한 줄: 좌측 언어 라벨, 우측 복사 아이콘. 복사 아이콘은 hover 때만 보이지만 자리는 유지
    var tools = document.createElement("div");
    tools.className = "code-tools";
    box.appendChild(tools);

    var lang = code.getAttribute("data-lang");
    var label = document.createElement("span");
    label.className = "code-lang";
    if (lang && lang !== "fallback") label.textContent = lang;
    tools.appendChild(label);

    var ICON_COPY = '<svg viewBox="0 0 16 16" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.5" aria-hidden="true"><rect x="5.5" y="5.5" width="8" height="8" rx="1.5"/><path d="M10.5 3.5v-1a1 1 0 0 0-1-1h-7a1 1 0 0 0-1 1v7a1 1 0 0 0 1 1h1"/></svg>';
    var ICON_OK = '<svg viewBox="0 0 16 16" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M3 8.5l3.2 3.2L13 5"/></svg>';
    var ICON_FAIL = '<svg viewBox="0 0 16 16" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M4 4l8 8M12 4l-8 8"/></svg>';

    var btn = document.createElement("button");
    btn.type = "button";
    btn.className = "code-copy";
    btn.innerHTML = ICON_COPY;
    btn.setAttribute("aria-label", "Copy code");
    btn.setAttribute("title", "Copy");
    btn.addEventListener("click", function () {
      var done = function (ok) {
        btn.innerHTML = ok ? ICON_OK : ICON_FAIL;
        btn.classList.toggle("is-done", ok);
        setTimeout(function () { btn.innerHTML = ICON_COPY; btn.classList.remove("is-done"); }, 1500);
      };
      if (navigator.clipboard && window.isSecureContext) {
        navigator.clipboard.writeText(code.textContent).then(function () { done(true); }, function () { done(false); });
      } else {
        // http 등 clipboard API 불가 환경 fallback
        var ta = document.createElement("textarea");
        ta.value = code.textContent;
        ta.style.position = "fixed";
        ta.style.opacity = "0";
        document.body.appendChild(ta);
        ta.select();
        var ok = false;
        try { ok = document.execCommand("copy"); } catch (e) {}
        document.body.removeChild(ta);
        done(ok);
      }
    });
    tools.appendChild(btn);
  });

  // ---- 2) TOC scroll spy ----
  var links = Array.prototype.slice.call(document.querySelectorAll(".page__right-sidebar .toc a[href^='#']"));
  if (!links.length || !("IntersectionObserver" in window)) return;

  var byId = {};
  links.forEach(function (a) { byId[decodeURIComponent(a.getAttribute("href").slice(1))] = a; });
  var heads = Object.keys(byId).map(function (id) { return document.getElementById(id); }).filter(Boolean);
  var visible = new Set();

  function mark() {
    // 화면 안에 보이는 헤딩 중 가장 위 것, 없으면 직전에 지나간 헤딩 유지
    var current = null;
    heads.forEach(function (h) { if (!current && visible.has(h)) current = h; });
    if (!current) return;
    links.forEach(function (a) { a.classList.remove("active"); });
    byId[current.id].classList.add("active");
  }

  var io = new IntersectionObserver(function (entries) {
    entries.forEach(function (e) {
      if (e.isIntersecting) visible.add(e.target); else visible.delete(e.target);
    });
    mark();
  }, { rootMargin: "0px 0px -70% 0px" });

  heads.forEach(function (h) { io.observe(h); });
})();
