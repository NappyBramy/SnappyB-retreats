/* sub-building.js
 * Χρώμα ανά κτίριο στις Υποβολές + επεξεργασία κτιρίου (με προειδοποίηση αν έχει ήδη γίνει generate).
 * Φορτώνεται ΜΕΤΑ το κύριο <script> του pistacchio-tool.html. Δεν αλλάζει generate / sync / TTLock.
 */
(function () {
  var LS = 'snb_subbldg';
  var over = {};
  try { over = JSON.parse(localStorage.getItem(LS) || '{}'); } catch (e) {}
  function persist() { try { localStorage.setItem(LS, JSON.stringify(over)); } catch (e) {} }

  /* ===== ΧΡΩΜΑΤΑ — άλλαξε εδώ τα hex αν θες άλλη απόχρωση ===== */
  var css = [
    ':root{--bld-l:#a8475a;--bld-p:#8dc63f;}',
    'body.dark{--bld-l:#d9788c;--bld-p:#b6e05a;}',
    '.sub-card.bld-l{box-shadow:inset 6px 0 0 var(--bld-l),0 8px 22px var(--glow);}',
    '.sub-card.bld-p{box-shadow:inset 6px 0 0 var(--bld-p),0 8px 22px var(--glow);}',
    '.sub-card.bld-l:not(.green):not(.orange){background:rgba(168,71,90,.14);border-color:rgba(168,71,90,.4);}',
    '.sub-card.bld-p:not(.green):not(.orange){background:rgba(141,198,63,.18);border-color:rgba(141,198,63,.5);}',
    'body.dark .sub-card.bld-l:not(.green):not(.orange){background:rgba(217,120,140,.16);border-color:rgba(217,120,140,.4);}',
    'body.dark .sub-card.bld-p:not(.green):not(.orange){background:rgba(182,224,90,.14);border-color:rgba(182,224,90,.4);}',
    '.bld-pill{font-size:.62rem;font-weight:700;padding:3px 9px;border-radius:20px;cursor:pointer;white-space:nowrap;display:inline-block;}',
    '.bld-pill.l{background:var(--bld-l);color:#fff;}',
    '.bld-pill.p{background:var(--bld-p);color:#1f3a05;}',
    '.bld-pill.n{background:rgba(95,109,120,.14);color:var(--gray);}'
  ].join('\n');
  var st = document.createElement('style');
  st.textContent = css;
  document.head.appendChild(st);

  /* Αν η φόρμα επισκέπτη στέλνει το κτίριο (όποιο πεδίο κι αν λέγεται), το πιάνουμε από την τιμή */
  function detect(s) {
    var skip = ['name', 'city', 'zip', 'id', 'phone', 'checkin', 'checkout', 'row', 'timestamp', 'ts', 'email'];
    var entries = Object.keys(s || {});
    for (var n = 0; n < entries.length; n++) {
      var k = entries[n];
      if (skip.indexOf(k.toLowerCase()) >= 0) continue;
      var t = String(s[k] == null ? '' : s[k]);
      if (/living|λίβινγκ|λιβινγκ/i.test(t)) return 'l';
      if (/pistacchio|pistachio|πιστάτσιο|πιστατσιο|πιστάκιο/i.test(t)) return 'p';
    }
    return '';
  }

  function get(s) {
    if (!s) return '';
    if (over[s.row]) return over[s.row];
    var gen = (typeof subStates !== 'undefined' && subStates[s.row]) ? subStates[s.row].prop : '';
    return gen || detect(s) || '';
  }

  function label(p) {
    return (p === 'l' ? '🏠 Living' : p === 'p' ? '🏡 Pistacchio' : '🏷️ Κτίριο;') + ' ✏️';
  }

  function apply(i) {
    var s = window._subs && window._subs[i];
    var card = document.getElementById('sc-' + i);
    if (!s || !card) return;
    var p = get(s);
    card.classList.remove('bld-p', 'bld-l');
    if (p) card.classList.add('bld-' + p);
    var pill = document.getElementById('sb-pill-' + i);
    if (pill) { pill.className = 'bld-pill ' + (p || 'n'); pill.textContent = label(p); }
  }

  /* Κάρτα: προσθέτουμε class κτιρίου + ετικέτα που πατιέται για αλλαγή */
  var origRender = window.renderSubCard;
  window.renderSubCard = function (s, i) {
    var html = origRender.apply(this, arguments);
    var p = get(s);
    var pill = '<span class="bld-pill ' + (p || 'n') + '" id="sb-pill-' + i +
      '" onclick="editSubBuilding(' + i + ',' + s.row + ')">' + label(p) + '</span>';
    html = html.replace(/class="([^"]*)sub-card"/, function (m, a) {
      return 'class="' + a + 'sub-card' + (p ? ' bld-' + p : '') + '"';
    });
    html = html.replace(/(<div class="name">[\s\S]*?<\/div>)/, function (m) {
      return '<div style="display:flex;flex-direction:column;gap:5px;align-items:flex-start">' + m + pill + '</div>';
    });
    return html;
  };

  /* Όταν πατάς Pistacchio / Living μέσα στην κάρτα, αλλάζει αμέσως και το χρώμα */
  var origSet = window.setSubProp;
  window.setSubProp = function (i, prop, btn) {
    origSet.apply(this, arguments);
    var s = window._subs && window._subs[i];
    if (s) { over[s.row] = prop; persist(); apply(i); }
  };

  /* Επεξεργασία κτιρίου από την ετικέτα */
  window.editSubBuilding = function (i, row) {
    var s = window._subs && window._subs[i];
    if (!s) return;
    var cur = get(s);
    var next = cur === 'p' ? 'l' : 'p';
    var nm = next === 'l' ? 'Living' : 'Pistacchio';
    var stt = (typeof subStates !== 'undefined' && subStates[row]) || {};

    if (stt.generated) {
      var msg = '⚠️ Ο κωδικός για ' + (stt.room || '') + ' έχει ήδη δημιουργηθεί (' + (stt.code || '') + '#).\n\n' +
        'Η αλλαγή σε ' + nm + ' θα αλλάξει ΜΟΝΟ την ετικέτα και το χρώμα της υποβολής.\n' +
        'ΔΕΝ αλλάζει τον κωδικό στις κλειδαριές ούτε το δωμάτιο στο tool.\n\n' +
        'Για πραγματική αλλαγή: ↩️ Επαναφορά κάρτας και νέο Generate.\n\nΣυνέχεια;';
      if (!confirm(msg)) return;
      over[row] = next; persist(); apply(i);
      return;
    }

    /* Δεν έχει γίνει generate: πατάμε το αντίστοιχο κουμπί κτιρίου ώστε να ενημερωθούν και τα δωμάτια */
    var card = document.getElementById('sc-' + i);
    var btns = card ? card.querySelectorAll('.plat-row .pb') : [];
    var btn = btns[next === 'p' ? 0 : 1];
    if (btn) window.setSubProp(i, next, btn);
    else { over[row] = next; persist(); apply(i); }
  };

  /* Καθαρισμός όταν διαγράφεται υποβολή */
  var origDel = window.deleteSub;
  window.deleteSub = function (i, row) {
    delete over[row]; persist();
    return origDel.apply(this, arguments);
  };

  /* Αν οι κάρτες έχουν ήδη φορτώσει πριν τρέξει αυτό το script, ξαναζωγράφισέ τες */
  if (window._subs && typeof loadSubs === 'function') { try { loadSubs(); } catch (e) {} }
})();
