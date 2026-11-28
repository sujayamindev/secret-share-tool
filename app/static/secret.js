// The secret page. Order matters in this file: the first thing it does is
// get the key out of the address bar.
(function () {
  'use strict';

  var main = document.getElementById('secret-main');
  var secretId = main.dataset.secretId;
  var storageKey = 'link-secret:' + secretId;

  // --- Step 1: move the key from the URL into sessionStorage -------------
  //
  // The key arrives as the URL fragment (after "#"). It must not still be in
  // the URL when the user leaves for the sign-in page: browsers carry a
  // fragment along through redirects, which would show the key to the
  // identity provider's page.
  //
  // sessionStorage is the right holding place because it is (a) never sent
  // in any request, (b) private to this site, and (c) private to this tab
  // and gone when the tab closes. It survives the trip to the sign-in page
  // and back because that happens in the same tab.
  function captureFragment() {
    var fragment = window.location.hash.slice(1);
    if (!fragment) {
      return false;
    }
    if (SecretCrypto.parseLinkSecret(fragment)) {
      try {
        sessionStorage.setItem(storageKey, fragment);
      } catch (_err) {
        // Storage unavailable (some private modes). The key is then lost on
        // navigation; the page will say the link is incomplete after sign-in.
      }
    }
    // replaceState rewrites the current history entry instead of adding one,
    // so the Back button does not lead to a URL with the key in it either.
    history.replaceState(null, '', window.location.pathname);
    return true;
  }

  captureFragment();

  // Opening the full link while already on this page changes only the
  // fragment. Browsers treat that as a jump within the same document: no
  // request, no reload, and this script does not run again — so without this
  // listener the key would sit in the address bar. Capture it the same way,
  // then reload so the page shows the right view for the new state.
  window.addEventListener('hashchange', function () {
    if (captureFragment()) {
      window.location.reload();
    }
  });

  function storedLinkSecret() {
    try {
      return sessionStorage.getItem(storageKey);
    } catch (_err) {
      return null;
    }
  }

  function forgetLinkSecret() {
    try {
      sessionStorage.removeItem(storageKey);
    } catch (_err) { /* nothing to forget */ }
  }

  // --- Step 2: show the right view ---------------------------------------
  var views = ['view-missing-key', 'view-sign-in', 'view-reveal', 'view-secret', 'view-gone',
    'view-lost'];

  function show(viewId) {
    views.forEach(function (id) {
      document.getElementById(id).hidden = id !== viewId;
    });
  }

  var linkSecret = storedLinkSecret();
  if (!window.isSecureContext || !window.crypto || !window.crypto.subtle) {
    show('view-missing-key');
    document.getElementById('missing-key-text').textContent =
      'This page needs a secure (HTTPS) connection to decrypt the secret.';
  } else if (!linkSecret) {
    // No key: the Reveal button is never offered, so nothing can be claimed
    // and the secret is untouched. Reopening the full link works.
    show('view-missing-key');
  } else {
    // Signed in or not, offer Reveal. This page cannot know whether the
    // secret is restricted to specific emails (the server did not look it
    // up), so it asks the server by trying; a restricted secret answers 401
    // without being consumed, and only then is sign-in shown.
    show('view-reveal');
  }

  // --- Step 3: reveal ------------------------------------------------------
  var revealButton = document.getElementById('reveal-btn');
  var revealError = document.getElementById('reveal-error');

  revealButton.addEventListener('click', async function () {
    revealButton.disabled = true;
    revealError.hidden = true;
    var claimed = false;   // true once the server has handed over and deleted
    try {
      var claimToken = await SecretCrypto.claimTokenFor(linkSecret);
      var response = await fetch('/api/secrets/' + secretId + '/claim', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ claim_token: claimToken })
      });

      if (response.status === 401) {
        // The secret is restricted to specific emails and this tab has no
        // (or an expired) session. Nothing was consumed. The key stays in
        // sessionStorage for the round trip through the sign-in page.
        show('view-sign-in');
        return;
      }
      if (!response.ok) {
        // Deliberately one message. The server gives the same answer for
        // "used", "expired", "not for this account" and "never existed".
        show('view-gone');
        return;
      }

      // The server has already deleted its copy, whatever happens below: drop
      // ours, and from here on never offer a retry.
      claimed = true;
      forgetLinkSecret();
      var body = await response.json();
      var plaintext = await SecretCrypto.decryptSecret(linkSecret, body.ciphertext, body.iv);
      // textContent, never innerHTML: the secret is shown as text even if it
      // happens to contain HTML.
      document.getElementById('secret-text').textContent = plaintext;
      show('view-secret');
    } catch (_err) {
      if (claimed) {
        // The response was cut off, or GCM's tag check rejected what it
        // held. Blaming the connection and offering a retry would be false.
        show('view-lost');
        return;
      }
      revealError.textContent = 'Could not reveal the secret. Check your connection and try again.';
      revealError.hidden = false;
      revealButton.disabled = false;
    }
  });

  // --- Copy and sign out ---------------------------------------------------
  var copyButton = document.getElementById('copy-btn');
  copyButton.addEventListener('click', function () {
    var text = document.getElementById('secret-text').textContent;
    navigator.clipboard.writeText(text).then(function () {
      copyButton.textContent = 'Copied!';
      copyButton.classList.add('copied');
      setTimeout(function () {
        copyButton.textContent = 'Copy';
        copyButton.classList.remove('copied');
      }, 2000);
    });
  });

  Array.prototype.forEach.call(document.querySelectorAll('.sign-out'), function (button) {
    button.addEventListener('click', async function () {
      button.disabled = true;
      var target = '/';
      try {
        var response = await fetch('/auth/logout', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: '{}'
        });
        var body = await response.json();
        if (typeof body.redirect === 'string') {
          target = body.redirect;
        }
      } catch (_err) { /* fall through to the home page */ }
      window.location.assign(target);
    });
  });
})();
