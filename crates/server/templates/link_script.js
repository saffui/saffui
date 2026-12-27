{#- Takes the link out of the address, which no server is sent, puts it in the
    form, and clears the address. Without one there, it takes the one the form
    was given back with. The page says so when there is none. It runs again for
    a link pasted later: the form holds the one read last, or nothing. -#}
(window.onhashchange = function read() {
  var form = document.getElementById("link-form");
  if (!form) { return; }
  var field = form.elements.namedItem("token");
  var token = location.hash.slice(1) || field.value;
  var whole = /^[A-Za-z0-9_-]{43}$/.test(token);
  field.value = whole ? token : "";
  document.getElementById("link-note").hidden = whole;
  form.querySelector("button").disabled = !whole;
  if (whole) { history.replaceState(null, "", location.pathname + location.search); }
})();
