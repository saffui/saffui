{#- Takes the link out of the address, which no server is sent, puts it in the
    form, and clears the address. The page says so when there is none, and
    starts again for a link pasted later. -#}
(function () {
  var form = document.getElementById("link-form");
  if (!form) { return; }
  window.onhashchange = function () { location.reload(); };
  var token = location.hash.slice(1);
  if (!/^[A-Za-z0-9_-]{43}$/.test(token)) {
    document.getElementById("link-note").hidden = false;
    return;
  }
  form.elements.namedItem("token").value = token;
  history.replaceState(null, "", location.pathname + location.search);
  form.querySelector("button").disabled = false;
})();
