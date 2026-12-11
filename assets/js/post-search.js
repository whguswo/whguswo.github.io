/*
 * 글 목록 검색: 제목/설명/분류/태그를 DOM 의 data-search 로 즉시 필터.
 * "/" 로 검색창 포커스, ?q= 로 공유 가능.
 */
(function () {
  var input = document.getElementById("post-search");
  if (!input) return;
  var items = Array.prototype.slice.call(document.querySelectorAll("#post-list .post-item"));
  var empty = document.getElementById("post-empty");

  function run() {
    var terms = input.value.trim().toLowerCase().split(/\s+/).filter(Boolean);
    var shown = 0;
    items.forEach(function (it) {
      var hay = it.getAttribute("data-search") || "";
      var ok = terms.every(function (t) { return hay.indexOf(t) >= 0; });
      it.hidden = !ok;
      if (ok) shown++;
    });
    if (empty) empty.hidden = shown > 0;
  }

  var q = new URLSearchParams(location.search).get("q");
  if (q) { input.value = q; run(); }

  input.addEventListener("input", function () {
    run();
    var u = new URL(location.href);
    if (input.value) u.searchParams.set("q", input.value); else u.searchParams.delete("q");
    history.replaceState(null, "", u);
  });

  document.addEventListener("keydown", function (e) {
    var tag = (e.target.tagName || "").toLowerCase();
    if (e.key === "/" && tag !== "input" && tag !== "textarea") { e.preventDefault(); input.focus(); }
    if (e.key === "Escape" && document.activeElement === input) { input.value = ""; run(); input.blur(); }
  });
})();
