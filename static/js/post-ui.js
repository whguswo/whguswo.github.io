/*
 * 글 상세 UX
 * 1) 코드 블록: 언어 라벨 + 복사 버튼
 * 2) 우측 TOC: 현재 읽는 절 하이라이트 (scroll spy)
 */
(function () {
  // ---- 1) code copy ----
  document.querySelectorAll(".content__body .highlight").forEach(function (box) {
    var code = box.querySelector("code");
    if (!code) return;

    // 우측 상단: [Copy][언어]. Copy 는 hover 때만 보이지만 자리는 유지해서 언어 라벨 위치가 흔들리지 않음
    var tools = document.createElement("div");
    tools.className = "code-tools";
    box.appendChild(tools);

    var btn = document.createElement("button");
    btn.type = "button";
    btn.className = "code-copy";
    btn.textContent = "Copy";
    btn.setAttribute("aria-label", "Copy code");
    btn.addEventListener("click", function () {
      var done = function (ok) {
        btn.textContent = ok ? "Copied" : "Failed";
        setTimeout(function () { btn.textContent = "Copy"; }, 1500);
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

    var lang = code.getAttribute("data-lang");
    if (lang && lang !== "fallback") {
      var label = document.createElement("span");
      label.className = "code-lang";
      label.textContent = lang;
      tools.appendChild(label);
    }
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
