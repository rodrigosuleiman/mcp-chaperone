/**
 * The two files the pages load, both from this server. The pages carry no
 * script and no style of their own, and nothing is loaded from anywhere else.
 */

/** `/static/style.css` */
export const STYLE_CSS = `:root { color-scheme: light dark; }
body { font-family: system-ui, sans-serif; margin: 0 auto; max-width: 72rem; padding: 1rem; line-height: 1.4; }
nav { display: flex; gap: 1rem; align-items: center; border-bottom: 1px solid #8888; padding-bottom: 0.5rem; }
nav .who { margin-left: auto; }
h1 { font-size: 1.4rem; }
table { border-collapse: collapse; width: 100%; }
th, td { text-align: left; padding: 0.3rem 0.6rem; border-bottom: 1px solid #8884; vertical-align: top; overflow-wrap: anywhere; }
dl { display: grid; grid-template-columns: max-content 1fr; gap: 0.3rem 1rem; }
dt { font-weight: 600; }
dd { margin: 0; overflow-wrap: anywhere; }
pre { border: 1px solid #8888; padding: 0.75rem; overflow: auto; white-space: pre-wrap; overflow-wrap: anywhere; }
textarea { width: 100%; min-height: 4rem; box-sizing: border-box; }
button { padding: 0.4rem 1rem; margin-right: 0.5rem; }
label { display: block; margin: 0.5rem 0 0.2rem; }
.notice { border-left: 4px solid #c80; padding: 0.3rem 0.75rem; }
.error { border-left: 4px solid #c00; padding: 0.3rem 0.75rem; }
.muted { opacity: 0.7; }
`;

/**
 * `/static/app.js`: signs in and out and sends a decision, each as a request
 * to the API. Whatever it shows, it shows as text: nothing the server answers
 * is ever read as HTML.
 */
export const APP_JS = `"use strict";
(function () {
  var UNREACHABLE = "The server could not be reached. Nothing was sent.";
  var UNREADABLE = "The server gave an answer that could not be read.";

  // The value tied to the session, which the page carries once somebody is signed in.
  var meta = document.querySelector('meta[name="chaperone-csrf"]');
  var csrf = meta ? meta.getAttribute("content") : "sign-in";

  function post(path, body) {
    return fetch(path, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-Chaperone-CSRF": csrf },
      body: JSON.stringify(body),
    }).then(function (response) {
      return response.json().then(
        function (answer) {
          return { ok: response.ok, answer: answer };
        },
        function () {
          return { ok: false, answer: { message: UNREADABLE } };
        }
      );
    });
  }

  function say(element, answer) {
    var message = answer !== null && typeof answer === "object" ? answer.message : undefined;
    element.textContent = typeof message === "string" ? message : UNREADABLE;
    element.hidden = false;
  }

  function fail(element) {
    return function () {
      element.textContent = UNREACHABLE;
      element.hidden = false;
    };
  }

  var login = document.getElementById("login-form");
  if (login) {
    login.addEventListener("submit", function (event) {
      var problem = document.getElementById("login-error");
      event.preventDefault();
      post("/api/login", { token: login.elements.token.value.trim() }).then(function (result) {
        if (result.ok) {
          window.location.assign("/");
        } else {
          say(problem, result.answer);
        }
      }, fail(problem));
    });
  }

  var logout = document.getElementById("logout");
  if (logout) {
    logout.addEventListener("click", function () {
      var leave = function () {
        window.location.assign("/login");
      };
      post("/api/logout", {}).then(leave, leave);
    });
  }

  var decision = document.getElementById("decision-form");
  if (decision) {
    Array.prototype.forEach.call(decision.querySelectorAll("button[data-action]"), function (button) {
      button.addEventListener("click", function () {
        var problem = document.getElementById("decision-error");
        var note = decision.elements.note.value;
        var action = button.getAttribute("data-action") === "approve" ? "approve" : "deny";
        var path = "/api/approvals/" + encodeURIComponent(decision.getAttribute("data-approval")) + "/" + action;
        post(path, note === "" ? {} : { note: note }).then(function (result) {
          if (result.ok) {
            window.location.reload();
          } else {
            say(problem, result.answer);
          }
        }, fail(problem));
      });
    });
  }
})();
`;
