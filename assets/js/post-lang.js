/*
 * 글 단위 선호 언어.
 * - 글 상세의 언어 버튼을 누르면 선택을 localStorage 에 저장
 * - 목록에서는 저장된 언어(없으면 브라우저 언어)의 번역본이 있는 글만 그 언어로 표시
 */
(function () {
  var KEY = "postLang";

  function preferred() {
    try { var s = localStorage.getItem(KEY); if (s) return s; } catch (e) {}
    return (navigator.language || "").slice(0, 2);
  }

  var pref = preferred();
  document.querySelectorAll("[data-langs]").forEach(function (item) {
    var langs = item.getAttribute("data-langs").split(",");
    if (langs.length < 2 || langs.indexOf(pref) < 0) return;
    item.querySelectorAll("[data-l]").forEach(function (el) {
      el.hidden = el.getAttribute("data-l") !== pref;
    });
    item.querySelectorAll("[data-badge]").forEach(function (el) {
      el.classList.toggle("active", el.getAttribute("data-badge") === pref);
    });
  });

  document.addEventListener("click", function (ev) {
    var a = ev.target.closest("[data-set-lang]");
    if (!a) return;
    try { localStorage.setItem(KEY, a.getAttribute("data-set-lang")); } catch (e) {}
  });
})();
