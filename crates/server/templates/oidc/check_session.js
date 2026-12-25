(() => {
    "use strict";
    const origins = new Set(Array.from(document.querySelectorAll("[data-origin]"), element => element.dataset.origin));
    const name = document.body.dataset.cookie + "=";
    const encoder = new TextEncoder();
    const request = /^([A-Za-z0-9._-]{1,64}) ([0-9a-f]{64})\.([A-Za-z0-9_-]{21}[AQgw])$/u;
    const marker = /^[A-Za-z0-9_-]{21}[AQgw]$/u;
    const pending = new Map();

    function readMarker() {
        const value = document.cookie.split(";").map(part => part.trimStart())
            .find(part => part.startsWith(name))?.slice(name.length);
        return value && marker.test(value) ? value : "";
    }

    async function check(client, origin, expected, salt) {
        const before = readMarker();
        const bytes = encoder.encode(client + " " + origin + " " + before + " " + salt);
        const hash = await crypto.subtle.digest("SHA-256", bytes);
        if (before !== readMarker()) {
            return "changed";
        }
        const actual = Array.from(new Uint8Array(hash), byte => byte.toString(16).padStart(2, "0")).join("");
        return actual === expected ? "unchanged" : "changed";
    }

    window.addEventListener("message", event => {
        const { source, origin } = event;
        if (!origins.has(origin) || !source || source.window !== source) {
            return;
        }
        const parts = typeof event.data === "string" && event.data.length <= 152
            ? request.exec(event.data) : null;
        if (!parts || parts[0] !== event.data) {
            source.postMessage("error", origin);
            return;
        }
        // Each origin is answered in the order it asked, and none waits for another.
        const [, client, expected, salt] = parts;
        const answered = (pending.get(origin) ?? Promise.resolve())
            .then(() => check(client, origin, expected, salt))
            .catch(() => "error")
            .then(result => source.postMessage(result, origin))
            .catch(() => {});
        pending.set(origin, answered);
        answered.then(() => {
            if (pending.get(origin) === answered) {
                pending.delete(origin);
            }
        });
    });
})();
