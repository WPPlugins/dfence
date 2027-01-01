/* Dfence visitor challenge solver (proof-of-work).
 * Loaded by the standalone challenge page (ChallengePage::render).
 * Reads token/difficulty/endpoint from the button's data attributes;
 * no secrets are present in this file or in the page. Extracted
 * verbatim from the former inline script (M15) — do not hand-edit
 * the SHA-256 constants.
 */
(function () {
  var statusEl = document.getElementById('sp-status');
  var btn = document.getElementById('sp-verify');
  var token = btn.getAttribute('data-token');
  var difficulty = parseInt(btn.getAttribute('data-difficulty') || '12', 10);
  function setStatus(msg) { if (statusEl) { statusEl.textContent = msg; } }
  function sha256Hex(str) {
    // Compact SHA-256 (public-domain style implementation), hex output.
    function rr(v, a) { return (v >>> a) | (v << (32 - a)); }
    var K = [0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
    var H = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    var bytes = []; for (var i = 0; i < str.length; i++) { var c = str.charCodeAt(i); if (c < 128) { bytes.push(c); } else if (c < 2048) { bytes.push(192 | (c >> 6), 128 | (c & 63)); } else { bytes.push(224 | (c >> 12), 128 | ((c >> 6) & 63), 128 | (c & 63)); } }
    var bitLen = bytes.length * 8; bytes.push(0x80);
    while ((bytes.length % 64) !== 56) { bytes.push(0); }
    for (var i = 7; i >= 0; i--) { bytes.push(Math.floor(bitLen / Math.pow(2, i * 8)) & 0xff); }
    for (var blk = 0; blk < bytes.length; blk += 64) {
      var w = new Array(64);
      for (var t = 0; t < 16; t++) { w[t] = (bytes[blk + t * 4] << 24) | (bytes[blk + t * 4 + 1] << 16) | (bytes[blk + t * 4 + 2] << 8) | bytes[blk + t * 4 + 3]; }
      for (var t2 = 16; t2 < 64; t2++) { var s0 = rr(w[t2-15],7) ^ rr(w[t2-15],18) ^ (w[t2-15] >>> 3); var s1 = rr(w[t2-2],17) ^ rr(w[t2-2],19) ^ (w[t2-2] >>> 10); w[t2] = (w[t2-16] + s0 + w[t2-7] + s1) | 0; }
      var a=H[0],b=H[1],c=H[2],d=H[3],e=H[4],f=H[5],g=H[6],h=H[7];
      for (var t3 = 0; t3 < 64; t3++) { var S1 = rr(e,6) ^ rr(e,11) ^ rr(e,25); var ch = (e & f) ^ ((~e) & g); var t1 = (h + S1 + ch + K[t3] + w[t3]) | 0; var S0 = rr(a,2) ^ rr(a,13) ^ rr(a,22); var mj = (a & b) ^ (a & c) ^ (b & c); var t4 = (S0 + mj) | 0; h=g;g=f;f=e;e=(d+t1)|0;d=c;c=b;b=a;a=(t1+t4)|0; }
      H[0]=(H[0]+a)|0;H[1]=(H[1]+b)|0;H[2]=(H[2]+c)|0;H[3]=(H[3]+d)|0;H[4]=(H[4]+e)|0;H[5]=(H[5]+f)|0;H[6]=(H[6]+g)|0;H[7]=(H[7]+h)|0;
    }
    var out = ''; for (var j = 0; j < 8; j++) { var hex = (H[j] >>> 0).toString(16); out += ('00000000' + hex).slice(-8); } return out;
  }
  function leadingZeroBits(hex) {
    var bits = 0;
    for (var i = 0; i < hex.length; i++) {
      var n = parseInt(hex[i], 16);
      if (n === 0) { bits += 4; continue; }
      if (n < 2) { bits += 3; } else if (n < 4) { bits += 2; } else if (n < 8) { bits += 1; }
      break;
    }
    return bits;
  }
  function solve(cid) {
    for (var nonce = 0; nonce < 5000000; nonce++) {
      var n = String(nonce);
      if (leadingZeroBits(sha256Hex(cid + ':' + n)) >= difficulty) { return n; }
    }
    return null;
  }
  btn.addEventListener('click', function () {
    btn.disabled = true;
    setStatus('Checking your browser…');
    var cid = btn.getAttribute('data-cid');
    setTimeout(function () {
      var nonce = '';
      if (btn.getAttribute('data-needs-pow') === '1') {
        nonce = solve(cid);
        if (nonce === null) { setStatus('Verification took too long. Please try again.'); btn.disabled = false; return; }
      }
      var body = new URLSearchParams({ token: token, nonce: nonce });
      var capField = btn.getAttribute('data-captcha-field');
      if (capField) {
        var capEl = document.querySelector('input[name="' + capField + '"], textarea[name="' + capField + '"]');
        if (capEl && capEl.value) { body.set(capField, capEl.value); }
      }
      fetch(btn.getAttribute('data-endpoint'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: body.toString(),
        credentials: 'same-origin'
      }).then(function (r) { return r.json(); }).then(function (data) {
        if (data && data.ok) {
          setStatus('Verified. Taking you back…');
          window.location.href = data.return_to || '/';
        } else {
          setStatus('Verification did not complete. Please try again.');
          btn.disabled = false;
        }
      }).catch(function () {
        setStatus('Verification did not complete. Please try again.');
        btn.disabled = false;
      });
    }, 0);
  });
})();