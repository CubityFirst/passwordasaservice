// workers.js

import { words, symbols } from './words.js';

const sortedWords = [...words].sort((a, b) => a.length - b.length);

export default {
  async fetch(request) {
    // --- Configuration ---
    const DEFAULT_THEME = 'light';
    const GENERATE_LOCALLY = true; // If true, do not send a password; generate on client
    const WORDS_VERSION = '1'; // Bump to invalidate client cache of /words.js
    const STYLES_VERSION = '5'; // Bump to invalidate client cache of /styles.css
    const MAX_PASSWORD_LENGTH = 32; // Regenerate if password exceeds this length
    const WORD_COUNT = 2; // Default number of words in Default strength passwords
    const bannedIPs = [
        "62.31.41.195", "2001:db8::1", "::1","193.117.174.128","193.117.174.129","193.117.174.130","193.117.174.131","193.117.174.132","193.117.174.133","193.117.174.134"
        // Add the specific IP addresses you want to ban here
    ];
    const WARNING_MESSAGE = "Warning: This is not an approved tool.";

    // --- Request Handling ---
    const userAgent = request.headers.get('user-agent') || '';
    const url = new URL(request.url);
    const pathname = url.pathname;
    const isCurl = userAgent.toLowerCase().includes('curl');
    const clientIP = request.headers.get('CF-Connecting-IP') || 'IP_UNKNOWN';

    // --- Check if IP is banned ---
    const isBanned = bannedIPs.includes(clientIP);

    // Determine effective local generation mode via cookie (default to GENERATE_LOCALLY)
    const cookieHeader = request.headers.get('Cookie') || '';
    let cookieLocal = null;
    try {
      const parts = cookieHeader.split(';').map(p => p.trim());
      for (const part of parts) {
        if (part.startsWith('local=')) { cookieLocal = part.substring(6); break; }
      }
    } catch (e) {}
    const effectiveGenerateLocally = (cookieLocal === '0' || cookieLocal === 'false') ? false : (cookieLocal === '1' || cookieLocal === 'true' ? true : GENERATE_LOCALLY);
    // Strength: 'strong' (default) or 'secure'
    let cookieStrength = null;
    try {
      const partsS = cookieHeader.split(';').map(p => p.trim());
      for (const part of partsS) { if (part.startsWith('strength=')) { cookieStrength = part.substring(9); break; } }
    } catch (e) {}
    const effectiveStrength = cookieStrength === 'secure' ? 'secure' : 'strong';
    // Max password length
    let cookieMaxLen = null;
    try {
      const partsM = cookieHeader.split(';').map(p => p.trim());
      for (const part of partsM) { if (part.startsWith('maxlen=')) { cookieMaxLen = part.substring(7); break; } }
    } catch (e) {}
    const parsedMaxLen = cookieMaxLen ? parseInt(cookieMaxLen, 10) : NaN;
    const effectiveMaxLength = (!isNaN(parsedMaxLen) && parsedMaxLen >= 8) ? parsedMaxLen : MAX_PASSWORD_LENGTH;
    // Word count
    let cookieWordCount = null;
    try {
      const partsW = cookieHeader.split(';').map(p => p.trim());
      for (const part of partsW) { if (part.startsWith('wordcount=')) { cookieWordCount = part.substring(10); break; } }
    } catch (e) {}
    const effectiveWordCount = cookieWordCount === '1' ? 1 : WORD_COUNT;
    // Mode: 'simple' or 'advanced'
    let cookieMode = null;
    try {
      const partsMode = cookieHeader.split(';').map(p => p.trim());
      for (const part of partsMode) { if (part.startsWith('mode=')) { cookieMode = part.substring(5); break; } }
    } catch (e) {}
    const effectiveMode = cookieMode === 'advanced' ? 'advanced' : 'simple';
    // Advanced settings
    let cookieAdvSymbols = null, cookieAdvDigits = null, cookieAdvLetters = null;
    try {
      const partsAdv = cookieHeader.split(';').map(p => p.trim());
      for (const part of partsAdv) {
        if (part.startsWith('adv_symbols=')) { cookieAdvSymbols = part.substring(12); }
        else if (part.startsWith('adv_digits=')) { cookieAdvDigits = part.substring(11); }
        else if (part.startsWith('adv_letters=')) { cookieAdvLetters = part.substring(12); }
      }
    } catch (e) {}
    const effectiveAdvSymbols = Math.min(10, Math.max(0, parseInt(cookieAdvSymbols || '', 10) || 1));
    const effectiveAdvDigits = Math.min(10, Math.max(0, parseInt(cookieAdvDigits || '', 10) || 4));
    const effectiveAdvLetters = Math.min(20, Math.max(0, parseInt(cookieAdvLetters || '', 10) || 8));
    // Advanced sub-mode settings
    let cookieAdvSub = null, cookieAdvFmt = null, cookieAdvDwCount = null, cookieAdvDwSep = null;
    let cookieAdvRandLen = null, cookieAdvRandMinSym = null, cookieAdvRandMinNum = null, cookieAdvRandMinLet = null, cookieAdvRandUpper = null;
    try {
      const partsAS = cookieHeader.split(';').map(p => p.trim());
      for (const part of partsAS) {
        if (part.startsWith('adv_sub=')) cookieAdvSub = part.substring(8);
        else if (part.startsWith('adv_fmt=')) cookieAdvFmt = part.substring(8);
        else if (part.startsWith('adv_dw_count=')) cookieAdvDwCount = part.substring(13);
        else if (part.startsWith('adv_dw_sep=')) cookieAdvDwSep = part.substring(11);
        else if (part.startsWith('adv_rand_len=')) cookieAdvRandLen = part.substring(13);
        else if (part.startsWith('adv_rand_minsym=')) cookieAdvRandMinSym = part.substring(16);
        else if (part.startsWith('adv_rand_minnum=')) cookieAdvRandMinNum = part.substring(16);
        else if (part.startsWith('adv_rand_minlet=')) cookieAdvRandMinLet = part.substring(16);
        else if (part.startsWith('adv_rand_upper=')) cookieAdvRandUpper = part.substring(15);
      }
    } catch (e) {}
    const effectiveAdvSub = cookieAdvSub === 'format' ? 'format' : (cookieAdvSub === 'diceware' ? 'diceware' : 'random');
    const effectiveAdvFmt = (cookieAdvFmt !== null && cookieAdvFmt !== '') ? cookieAdvFmt : '%rw%rw%rs%rn{4}';
    const effectiveAdvDwCount = Math.min(10, Math.max(2, parseInt(cookieAdvDwCount || '', 10) || 5));
    const effectiveAdvDwSep = cookieAdvDwSep !== null ? cookieAdvDwSep : '-';
    const effectiveAdvRandLen = Math.min(128, Math.max(4, parseInt(cookieAdvRandLen || '', 10) || 16));
    const effectiveAdvRandMinSym = Math.min(20, Math.max(0, parseInt(cookieAdvRandMinSym || '', 10) || 1));
    const effectiveAdvRandMinNum = Math.min(20, Math.max(0, parseInt(cookieAdvRandMinNum || '', 10) || 1));
    const effectiveAdvRandMinLet = Math.min(20, Math.max(0, parseInt(cookieAdvRandMinLet || '', 10) || 8));
    const effectiveAdvRandUpper = cookieAdvRandUpper === null ? true : cookieAdvRandUpper === '1';
    // Non-ambiguous mode
    let cookieNoAmbig = null;
    try {
      const partsNA = cookieHeader.split(';').map(p => p.trim());
      for (const part of partsNA) { if (part.startsWith('noambig=')) { cookieNoAmbig = part.substring(8); break; } }
    } catch (e) {}
    const effectiveNoAmbig = cookieNoAmbig === null ? true : cookieNoAmbig === '1';

    // --- Serve words.js for client-side generation ---
    if (pathname === '/words.js') {
      const wordsJs = `export const words = ${JSON.stringify(words)};\nexport const symbols = ${JSON.stringify(symbols)};`;
      const etag = '"w-' + words.length + '-s-' + symbols.length + '"';
      const reqEtag = request.headers.get('If-None-Match');
      if (reqEtag && reqEtag === etag) {
        return new Response(null, { status: 304 });
      }
      return new Response(wordsJs, {
        headers: {
          'content-type': 'application/javascript;charset=UTF-8',
          'cache-control': 'public, max-age=31536000, immutable',
          'etag': etag
        }
      });
    }


    // --- Password Generation Logic ---
    function getRandomInt(max) { const randomBuffer = new Uint32Array(1); crypto.getRandomValues(randomBuffer); if (max <= 0) return 0; return randomBuffer[0] % max; }
    const wordPool = (() => { const maxWordLen = Math.floor((effectiveMaxLength - 5) / effectiveWordCount); const pool = sortedWords.filter(w => w.length <= maxWordLen); return pool.length ? pool : sortedWords; })();
    function getRandomWord() { if (!wordPool.length) return 'WORD_ERR'; return wordPool[getRandomInt(wordPool.length)]; }
    function getRandomSymbol() { if (!symbols || symbols.length === 0) return 'SYM_ERR'; const index = getRandomInt(symbols.length); return symbols[index]; }
    function getRandomNumberString(length) { if (length <= 0) return ''; const randomBytes = new Uint8Array(length); crypto.getRandomValues(randomBytes); return Array.from(randomBytes).map(byte => byte % 10).join(''); }
    const SECURE_CHARSET = '23456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz!@#$%^&*';
    const SECURE_SYMBOLS = '!@#$%^&*';
    const SECURE_DIGITS = '23456789';
    function getRandomFromCharset(length, charset) {
      if (!length) return '';
      const out = [];
      const randomBytes = new Uint8Array(length);
      crypto.getRandomValues(randomBytes);
      const base = charset.length;
      for (let i = 0; i < length; i++) { out.push(charset[randomBytes[i] % base]); }
      return out.join('');
    }
    function generateSecureWithSymbol(length) {
      if (!length) return '';
      const out = [];
      const randomBytes = new Uint8Array(length);
      crypto.getRandomValues(randomBytes);
      const base = SECURE_CHARSET.length;
      let hasSymbol = false;
      let hasDigit = false;
      for (let i = 0; i < length; i++) {
        const ch = SECURE_CHARSET[randomBytes[i] % base];
        if (SECURE_SYMBOLS.indexOf(ch) !== -1) hasSymbol = true;
        if (SECURE_DIGITS.indexOf(ch) !== -1) hasDigit = true;
        out.push(ch);
      }
      if (!hasSymbol) {
        const idxBuf = new Uint8Array(1);
        crypto.getRandomValues(idxBuf);
        const replaceIdx = idxBuf[0] % length;
        const symBuf = new Uint8Array(1);
        crypto.getRandomValues(symBuf);
        out[replaceIdx] = SECURE_SYMBOLS[symBuf[0] % SECURE_SYMBOLS.length];
        // If we replaced the only digit, we will add one below.
      }
      if (!hasDigit) {
        const idxBuf = new Uint8Array(1);
        crypto.getRandomValues(idxBuf);
        const replaceIdx = idxBuf[0] % length;
        const digBuf = new Uint8Array(1);
        crypto.getRandomValues(digBuf);
        out[replaceIdx] = SECURE_DIGITS[digBuf[0] % SECURE_DIGITS.length];
      }
      return out.join('');
    }
    function generatePasswordByStrength(strength) {
      if (strength === 'advanced') {
        const AMBIG_S = new Set(['0','O','o','1','l','I','i']);
        const filterA = s => s.split('').filter(c => !AMBIG_S.has(c)).join('');
        if (effectiveAdvSub === 'format') {
          const fmt = effectiveAdvFmt;
          const ALNUM = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
          const NON_AMBIG_SET = 'abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789';
          const TOKS = ['rna', 'ra', 'rn', 'rw', 'rs'];
          const GEN = { rn: () => String(getRandomInt(10)), ra: () => ALNUM[getRandomInt(ALNUM.length)], rna: () => NON_AMBIG_SET[getRandomInt(NON_AMBIG_SET.length)], rw: () => getRandomWord(), rs: () => getRandomSymbol() };
          let out = '', i = 0;
          while (i < fmt.length) {
            if (fmt[i] === '%') {
              let matched = false;
              for (const tok of TOKS) {
                if (fmt.startsWith(tok, i + 1)) {
                  let rep = 1, j = i + 1 + tok.length;
                  if (j < fmt.length && fmt[j] === '{') {
                    let k = j + 1, ns = '';
                    while (k < fmt.length && fmt[k] >= '0' && fmt[k] <= '9') { ns += fmt[k++]; }
                    if (ns && k < fmt.length && fmt[k] === '}') { rep = parseInt(ns, 10); j = k + 1; }
                  }
                  for (let r = 0; r < rep; r++) out += GEN[tok]();
                  i = j; matched = true; break;
                }
              }
              if (!matched) { out += fmt[i++]; }
            } else { out += fmt[i++]; }
          }
          return out;
        }
        if (effectiveAdvSub === 'diceware') {
          const dwWords = [];
          for (let i = 0; i < effectiveAdvDwCount; i++) dwWords.push(getRandomWord());
          return dwWords.join(effectiveAdvDwSep);
        }
        // random sub-mode
        const lower = 'abcdefghijklmnopqrstuvwxyz';
        const upper = effectiveAdvRandUpper ? 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' : '';
        let letters = effectiveNoAmbig ? filterA(lower + upper) : (lower + upper);
        if (!letters.length) letters = lower;
        const nums = effectiveNoAmbig ? '23456789' : '0123456789';
        const syms = '!@#$%^&*';
        const charset = letters + nums + syms;
        const chars = [];
        for (let i = 0; i < effectiveAdvRandMinLet; i++) chars.push(letters[getRandomInt(letters.length)]);
        for (let i = 0; i < effectiveAdvRandMinNum; i++) chars.push(nums[getRandomInt(nums.length)]);
        for (let i = 0; i < effectiveAdvRandMinSym; i++) chars.push(syms[getRandomInt(syms.length)]);
        while (chars.length < effectiveAdvRandLen) chars.push(charset[getRandomInt(charset.length)]);
        for (let i = chars.length - 1; i > 0; i--) { const j = getRandomInt(i + 1); const tmp = chars[i]; chars[i] = chars[j]; chars[j] = tmp; }
        return chars.join('');
      }
      if (strength === 'secure') {
        return generateSecureWithSymbol(Math.min(24, effectiveMaxLength));
      }
      let pw;
      let attempts = 0;
      do {
        let wordPart = '';
        for (let i = 0; i < effectiveWordCount; i++) wordPart += getRandomWord();
        pw = `${wordPart}${getRandomSymbol()}${getRandomNumberString(4)}`;
        attempts++;
      } while (pw.length > effectiveMaxLength && attempts < 200);
      return pw;
    }

    // --- API Endpoints ---
    if (pathname === '/password/default' || pathname === '/password/random') {
      const nRaw = parseInt(url.searchParams.get('n') || '1', 10);
      const count = (!isNaN(nRaw) && nRaw >= 1 && nRaw <= 101) ? nRaw : 1;
      const isJson = (url.searchParams.get('format') || '').toLowerCase() === 'json';
      const maxRaw = parseInt(url.searchParams.get('max') || '', 10);
      const apiMaxLen = (!isNaN(maxRaw) && maxRaw >= 8 && maxRaw <= 128) ? maxRaw : MAX_PASSWORD_LENGTH;
      function generateApiDefault(maxLen) {
        const pool = sortedWords.filter(w => w.length <= maxLen - 5);
        const wp = pool.length ? pool : sortedWords;
        let pw;
        let attempts = 0;
        do {
          pw = wp[getRandomInt(wp.length)] + wp[getRandomInt(wp.length)] + getRandomSymbol() + getRandomNumberString(4);
          attempts++;
        } while (pw.length > maxLen && attempts < 200);
        return pw;
      }
      const passwords = [];
      for (let i = 0; i < count; i++) {
        passwords.push(pathname === '/password/random' ? generatePasswordByStrength('secure') : generateApiDefault(apiMaxLen));
      }
      const body = isJson ? JSON.stringify(passwords) : passwords.join('\n');
      return new Response(body, {
        headers: {
          'content-type': isJson ? 'application/json;charset=UTF-8' : 'text/plain;charset=UTF-8',
          'Access-Control-Allow-Origin': '*'
        }
      });
    }

    // (All CSS is served from /public/styles.css)
    function escAttr(s) { return String(s).replace(/&/g,'&amp;').replace(/"/g,'&quot;').replace(/</g,'&lt;').replace(/>/g,'&gt;'); }

    let result = '';
    if (!effectiveGenerateLocally) {
      result = generatePasswordByStrength(effectiveMode === 'advanced' ? 'advanced' : effectiveStrength);
    }
    function wrapSecureHTML(s) {
      const out = [];
      for (let i = 0; i < s.length; i++) {
        const ch = s[i];
        if (/[0-9]/.test(ch)) { out.push('<span class="char-num">' + ch + '</span>'); continue; }
        if (/[!@#\$%\^&\*]/.test(ch)) { out.push('<span class="char-sym">' + ch + '</span>'); continue; }
        out.push(ch);
      }
      return out.join('');
    }
    const resultHtml = (!effectiveGenerateLocally && result) ? wrapSecureHTML(result) : result;

    // --- Response Handling ---
    if (isCurl) {
      const out = generatePasswordByStrength(effectiveStrength);
      return new Response(out, {
        headers: { 'content-type': 'text/plain;charset=UTF-8' }
      });
    }

    const warningHtml = isBanned ? `
      <div id="ipWarning">
        ${WARNING_MESSAGE}
      </div>
    ` : '';

    // --- HTML Response ---
    const html = `
      <!DOCTYPE html>
      <html lang="en">
      <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>Password Generator</title>
        <link rel="preconnect" href="https://fonts.googleapis.com">
        <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
        <link href="https://fonts.googleapis.com/css2?family=Roboto+Mono&display=swap" rel="stylesheet">
        <script src="https://cdn.jsdelivr.net/npm/lucide@latest/dist/umd/lucide.min.js"></script>
        <meta name="color-scheme" content="dark light">
        <script>
          (function() {
            try {
              var saved = localStorage.getItem('theme');
              if (saved === 'dark') {
                document.documentElement.classList.add('pre-dark');
              }
            } catch (e) {}
          })();
        </script>
        <style>
          /* Preload dark background to avoid white flash in dark mode */
          html.pre-dark, html.pre-dark body { background: #111; color: #eee; }
        </style>
        <link rel="stylesheet" href="/styles.css?v=${STYLES_VERSION}">
      </head>
      <body>
        <div id="infoButton" class="top-left-button" role="button" aria-label="Show information"><i data-lucide="info"></i></div>
        <div id="themeToggle" class="top-left-button" role="button" aria-label="Toggle theme"></div>
        <div id="apiButton" class="top-left-button" role="button" aria-label="Show API documentation"><i data-lucide="code"></i></div>
        <div id="menuButton" class="top-right-button" aria-label="Menu"><i data-lucide="menu"></i></div>
        <div id="menuDropdown" role="menu" aria-label="Recent passwords" style="display: none;">
          <div class="menu-section" id="localToggleSection">
            <div class="toggle-row">
              <label for="localToggle">Generate Locally</label>
              <label class="switch">
                <input type="checkbox" id="localToggle" aria-label="Enable Local Generation" ${effectiveGenerateLocally ? 'checked' : ''}>
                <span class="slider"></span>
              </label>
            </div>
            <p class="menu-hint">By default all passwords are generated locally. Disabling this will refresh the page and the server will generate your password(s).</p>
          </div>
          <div class="menu-section" id="strengthSection">
            <div class="toggle-row">
              <label>Password Mode</label>
              <div class="mode-tabs">
                <button class="mode-tab${effectiveMode === 'advanced' ? '' : ' active'}" id="modeSimpleBtn" aria-pressed="${effectiveMode !== 'advanced'}">Simple</button>
                <button class="mode-tab${effectiveMode === 'advanced' ? ' active' : ''}" id="modeAdvancedBtn" aria-pressed="${effectiveMode === 'advanced'}">Advanced</button>
              </div>
            </div>
            <div id="simpleModePanel"${effectiveMode === 'advanced' ? ' style="display:none"' : ''}>
              <div class="toggle-row" style="margin-top:10px">
                <label for="strengthSelect">Strength</label>
                <div class="select-wrap">
                  <select id="strengthSelect" class="menu-select" aria-label="Password Strength">
                    <option value="strong" ${effectiveStrength === 'secure' ? '' : 'selected'}>Default</option>
                    <option value="secure" ${effectiveStrength === 'secure' ? 'selected' : ''}>Random</option>
                  </select>
                </div>
              </div>
              <p class="menu-hint">Default is our memorable option; use this if you will be typing the password. Random is more secure in theory but harder to type; use this if you rely on a password manager.</p>
            </div>
            <div id="advancedModePanel"${effectiveMode === 'advanced' ? '' : ' style="display:none"'}>
              <div class="toggle-row" style="margin-top:10px">
                <label>Type</label>
                <div class="mode-tabs">
                  <button class="mode-tab${effectiveAdvSub !== 'format' && effectiveAdvSub !== 'diceware' ? ' active' : ''}" id="advSubRandomBtn" aria-pressed="${effectiveAdvSub !== 'format' && effectiveAdvSub !== 'diceware'}">Random</button>
                  <button class="mode-tab${effectiveAdvSub === 'format' ? ' active' : ''}" id="advSubFormatBtn" aria-pressed="${effectiveAdvSub === 'format'}">Format</button>
                  <button class="mode-tab${effectiveAdvSub === 'diceware' ? ' active' : ''}" id="advSubDicewareBtn" aria-pressed="${effectiveAdvSub === 'diceware'}">Diceware</button>
                </div>
              </div>
              <div id="advRandomPanel"${effectiveAdvSub === 'format' || effectiveAdvSub === 'diceware' ? ' style="display:none"' : ''}>
                <div class="toggle-row" style="margin-top:10px">
                  <label for="advRandLenInput">Length</label>
                  <input type="number" id="advRandLenInput" class="menu-input" min="4" max="128" value="${effectiveAdvRandLen}" aria-label="Password length">
                </div>
                <div class="toggle-row" style="margin-top:8px">
                  <label for="advRandMinLetInput">Min Letters</label>
                  <input type="number" id="advRandMinLetInput" class="menu-input" min="0" max="20" value="${effectiveAdvRandMinLet}" aria-label="Minimum letters">
                </div>
                <div class="toggle-row" style="margin-top:8px">
                  <label for="advRandMinNumInput">Min Numbers</label>
                  <input type="number" id="advRandMinNumInput" class="menu-input" min="0" max="20" value="${effectiveAdvRandMinNum}" aria-label="Minimum numbers">
                </div>
                <div class="toggle-row" style="margin-top:8px">
                  <label for="advRandMinSymInput">Min Symbols</label>
                  <input type="number" id="advRandMinSymInput" class="menu-input" min="0" max="20" value="${effectiveAdvRandMinSym}" aria-label="Minimum symbols">
                </div>
                <div class="toggle-row" style="margin-top:8px">
                  <label for="advRandUpperToggle">Uppercase</label>
                  <label class="switch">
                    <input type="checkbox" id="advRandUpperToggle" aria-label="Include uppercase letters" ${effectiveAdvRandUpper ? 'checked' : ''}>
                    <span class="slider"></span>
                  </label>
                </div>
                <div class="toggle-row" style="margin-top:8px">
                  <label for="noAmbigToggle">Non-ambiguous</label>
                  <label class="switch">
                    <input type="checkbox" id="noAmbigToggle" aria-label="Remove ambiguous characters" ${effectiveNoAmbig ? 'checked' : ''}>
                    <span class="slider"></span>
                  </label>
                </div>
                <p class="menu-hint">Fixed-length password with minimum per-class requirements, filled randomly from the remaining charset.</p>
              </div>
              <div id="advFormatPanel"${effectiveAdvSub === 'format' ? '' : ' style="display:none"'}>
                <div style="margin-top:10px">
                  <input type="text" id="advFormatInput" class="menu-input menu-input-full" placeholder="%rw%rw%rs%rn{4}" value="${escAttr(effectiveAdvFmt)}" aria-label="Password format string">
                </div>
                <p class="menu-hint" style="line-height:1.8"><code>%rn</code> — digit<br><code>%ra</code> — alphanumeric<br><code>%rna</code> — non-ambiguous<br><code>%rw</code> — word<br><code>%rs</code> — symbol<br>Append <code>{n}</code> to repeat, e.g. <code>%rn{4}</code> → four digits.</p>
              </div>
              <div id="advDicewarePanel"${effectiveAdvSub === 'diceware' ? '' : ' style="display:none"'}>
                <div class="toggle-row" style="margin-top:10px">
                  <label for="advDwCountInput">Words</label>
                  <input type="number" id="advDwCountInput" class="menu-input" min="2" max="10" value="${effectiveAdvDwCount}" aria-label="Number of words">
                </div>
                <div class="toggle-row" style="margin-top:8px">
                  <label for="advDwSepInput">Separator</label>
                  <input type="text" id="advDwSepInput" class="menu-input menu-input-sep" maxlength="5" value="${escAttr(effectiveAdvDwSep)}" aria-label="Word separator">
                </div>
                <p class="menu-hint">Combines random words with a separator. More words = exponentially more entropy.</p>
              </div>
            </div>
          </div>
          <div class="menu-section" id="wordCountSection"${(effectiveStrength === 'secure' || effectiveMode === 'advanced') ? ' style="display:none"' : ''}>
            <div class="toggle-row">
              <label for="wordCountSelect">Word Count</label>
              <div class="select-wrap">
                <select id="wordCountSelect" class="menu-select" aria-label="Word Count">
                  <option value="1" ${effectiveWordCount === 1 ? 'selected' : ''}>1 word</option>
                  <option value="2" ${effectiveWordCount === 2 ? 'selected' : ''}>2 words</option>
                </select>
              </div>
            </div>
            <p class="menu-hint">Number of words combined in the Default password. Fewer words are shorter; more words are harder to guess.</p>
          </div>
          <div class="menu-section" id="maxLengthSection"${(effectiveStrength === 'secure' || effectiveMode === 'advanced') ? ' style="display:none"' : ''}>
            <div class="toggle-row">
              <label for="maxLengthInput">Max Password Length</label>
              <input type="number" id="maxLengthInput" class="menu-input" min="8" max="128" value="${effectiveMaxLength}" aria-label="Maximum password length">
            </div>
            <p class="menu-hint">Passwords that exceed this length will be regenerated. Applies to the Default strength mode.</p>
          </div>
          <div class="menu-section" id="analysisToggleSection">
            <div class="toggle-row">
              <label for="analysisToggle">Local Strength Analysis</label>
              <label class="switch">
                <input type="checkbox" id="analysisToggle" aria-label="Enable Local Password Analysis">
                <span class="slider"></span>
              </label>
            </div>
            <p class="menu-hint">Shows a strength bar below your password using <a href="https://github.com/dropbox/zxcvbn" target="_blank" rel="noopener noreferrer">zxcvbn</a>, which checks against common words, patterns, and known attacks to estimate how hard the password would be to crack. Analysis runs entirely in your browser.</p>
          </div>
          <div class="menu-section" id="historyToggleSection">
            <div class="toggle-row">
              <label for="historyToggle">Password History</label>
              <label class="switch">
                <input type="checkbox" id="historyToggle" aria-label="Enable Password History">
                <span class="slider"></span>
              </label>
            </div>
            <p class="menu-hint">For security reasons, Password History is disabled by default. If you wish to turn this on, please click the toggle above.</p>
          </div>
          <div class="header-row">
            <h3>Recent passwords</h3>
            <button id="clearHistoryBtn" class="mini-button" aria-label="Clear password history">Clear History</button>
          </div>
          <ul id="recentList"></ul>
        </div>

        ${warningHtml}

        <div class="main-content">
           <h1 id="password" ${effectiveGenerateLocally ? 'data-placeholder="1"' : ''}>${effectiveGenerateLocally ? ' ' : resultHtml}</h1>
           <div id="strengthBarContainer" style="display:none;">
             <div id="strengthBar">
               <div class="strength-segment"></div>
               <div class="strength-segment"></div>
               <div class="strength-segment"></div>
               <div class="strength-segment"></div>
               <div class="strength-segment"></div>
             </div>
             <span id="strengthLabel"></span>
           </div>
           <button class="refresh-button" onclick="${effectiveGenerateLocally ? 'generateLocalPassword()' : 'window.location.reload()'}" aria-label="Refresh Page">
             <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="currentColor" width="24" height="24" aria-hidden="true">
               <path d="M12 6V3L8 7l4 4V8c2.76 0 5 2.24 5 5a5 5 0 01-5 5 5 5 0 01-4.9-4H6.02a7.003 7.003 0 006.98 6c3.87 0 7-3.13 7-7s-3.13-7-7-7z"/>
             </svg>
           </button>
        </div>

        <div id="toast">
          <span>Copied to clipboard!</span>
          <button class="close-button" onclick="hideToast()" aria-label="Close toast">&times;</button>
        </div>

        <div id="infoWindow" role="dialog" aria-labelledby="infoHeading" aria-modal="true" style="display: none;">
          <h2 id="infoHeading"><b>About</b></h2>
          <p>This page was created due to my personal disgust of <a href="https://dinopass.com/" target="_blank" rel="noopener noreferrer">Dinopass</a>.</p>
          <p>The passwords generated here combine random words, symbols, and numbers to create stronger, memorable passwords that generally align with modern security recommendations.</p>
          <p>A good tool to check password strength is Dropbox's <a href="https://github.com/dropbox/zxcvbn" target="_blank" rel="noopener noreferrer">zxcvbn</a> which analyzes password complexity against common patterns that might get used in password attacks.</p>
          <button class="close-button" aria-label="Close information window">X</button> </div>

        <div id="apiWindow" role="dialog" aria-labelledby="apiHeading" aria-modal="true" style="display: none;">
          <h2 id="apiHeading"><b>API</b></h2>
          <p>No key required.</p>
          <p><b>Endpoints</b></p>
          <p><code>/password/default</code> — memorable (word + word + symbol + 4 digits)</p>
          <p><code>/password/random</code> — secure random (24 chars, mixed charset)</p>
          <p><b>Parameters</b></p>
          <p><code>n=&lt;1–101&gt;</code> — number of passwords to return (default: 1)</p>
          <p><code>format=json</code> — JSON array instead of plain text (one per line)</p>
          <p><code>max=&lt;8–128&gt;</code> — max length for <code>/password/default</code> (default: 32)</p>
          <p><b>Examples</b></p>
          <span class="api-example">/password/default
/password/random?n=5
/password/default?max=24&amp;format=json
/password/random?n=3&amp;format=json</span>
          <button class="close-button" aria-label="Close API window">X</button>
        </div>

        <script>
          // --- Global Helper Functions ---
          function showToast() { const toast = document.getElementById('toast'); if (!toast) return; clearTimeout(window.toastTimeout); toast.classList.add('show'); window.toastTimeout = setTimeout(() => { toast.classList.remove('show'); }, 1500); }
          function hideToast() { const toast = document.getElementById('toast'); if (!toast) return; toast.classList.remove('show'); clearTimeout(window.toastTimeout); }

          // --- IIFE for Scoped Client-Side JavaScript ---
          (function() {
            const passwordElement = document.getElementById('password');
            const infoWindow = document.getElementById('infoWindow');
            const infoButton = document.getElementById('infoButton');
            const themeToggle = document.getElementById('themeToggle');
            const menuButton = document.getElementById('menuButton');
            const menuDropdown = document.getElementById('menuDropdown');
            const recentListEl = document.getElementById('recentList');
            const infoCloseButton = infoWindow ? infoWindow.querySelector('.close-button') : null;
            const storageToggle = document.getElementById('historyToggle');
            const clearHistoryBtn = document.getElementById('clearHistoryBtn');
            const localToggle = document.getElementById('localToggle');
            const strengthSelect = document.getElementById('strengthSelect');
            const maxLengthInput = document.getElementById('maxLengthInput');
            const wordCountSelect = document.getElementById('wordCountSelect');
            const wordCountSection = document.getElementById('wordCountSection');
            const maxLengthSection = document.getElementById('maxLengthSection');
            const modeSimpleBtn = document.getElementById('modeSimpleBtn');
            const modeAdvancedBtn = document.getElementById('modeAdvancedBtn');
            const simpleModePanel = document.getElementById('simpleModePanel');
            const advancedModePanel = document.getElementById('advancedModePanel');
            const noAmbigToggle = document.getElementById('noAmbigToggle');
            const advSubRandomBtn = document.getElementById('advSubRandomBtn');
            const advSubFormatBtn = document.getElementById('advSubFormatBtn');
            const advSubDicewareBtn = document.getElementById('advSubDicewareBtn');
            const advRandomPanel = document.getElementById('advRandomPanel');
            const advFormatPanel = document.getElementById('advFormatPanel');
            const advDicewarePanel = document.getElementById('advDicewarePanel');
            const advRandLenInput = document.getElementById('advRandLenInput');
            const advRandMinLetInput = document.getElementById('advRandMinLetInput');
            const advRandMinNumInput = document.getElementById('advRandMinNumInput');
            const advRandMinSymInput = document.getElementById('advRandMinSymInput');
            const advRandUpperToggle = document.getElementById('advRandUpperToggle');
            const advFormatInput = document.getElementById('advFormatInput');
            const advDwCountInput = document.getElementById('advDwCountInput');
            const advDwSepInput = document.getElementById('advDwSepInput');
            const apiWindow = document.getElementById('apiWindow');
            const apiButton = document.getElementById('apiButton');
            const apiCloseButton = apiWindow ? apiWindow.querySelector('.close-button') : null;
            const analysisToggle = document.getElementById('analysisToggle');
            const strengthBarContainer = document.getElementById('strengthBarContainer');
            const strengthLabel = document.getElementById('strengthLabel');

            // --- Helper Functions (IIFE scope) ---
            function closeInfoWindow() { if (infoWindow) { infoWindow.style.display = 'none'; } }
            function showInfoWindow() { if (infoWindow) { infoWindow.style.display = 'block'; } }
            function closeApiWindow() { if (apiWindow) { apiWindow.style.display = 'none'; } }
            function showApiWindow() { if (apiWindow) { apiWindow.style.display = 'block'; } }
            function applyTheme(theme) { if (theme === 'dark') { document.body.classList.add('dark'); themeToggle.innerHTML = '<i data-lucide="sun"></i>'; themeToggle.setAttribute('aria-label', 'Switch to light theme'); } else { document.body.classList.remove('dark'); themeToggle.innerHTML = '<i data-lucide="moon"></i>'; themeToggle.setAttribute('aria-label', 'Switch to dark theme'); } if (typeof lucide !== 'undefined') { lucide.createIcons(); } }
            function isStorageAllowed() { try { return localStorage.getItem('allow_storage') === '1'; } catch (e) { return false; } }
            function toggleTheme() { const isDark = document.body.classList.contains('dark'); const newTheme = isDark ? 'light' : 'dark'; try { localStorage.setItem('theme', newTheme); } catch (e) { console.warn("LocalStorage not available."); } applyTheme(newTheme); }

            // Recent passwords cache (localStorage)
            const RECENT_KEY = 'recent_passwords_v1';
            function readRecent() {
              if (!isStorageAllowed()) { return []; }
              try {
                const raw = localStorage.getItem(RECENT_KEY);
                if (!raw) return [];
                const parsed = JSON.parse(raw);
                return Array.isArray(parsed) ? parsed : [];
              } catch (e) { console.warn('Failed to read recent passwords'); return []; }
            }
            function writeRecent(list) {
              if (!isStorageAllowed()) { return; }
              try { localStorage.setItem(RECENT_KEY, JSON.stringify(list)); } catch (e) { console.warn('Failed to write recent passwords'); }
            }
            function upsertRecentPassword(pw) {
              if (!pw) return [];
              if (!isStorageAllowed()) { return []; }
              const list = readRecent();
              const existing = list.find(item => item && item.value === pw);
              // Remove existing duplicates
              const filtered = list.filter(item => item && item.value !== pw);
              // Add new to front
              filtered.unshift({ value: pw, copied: existing ? !!existing.copied : false, copyCount: typeof (existing && existing.copyCount) === 'number' ? existing.copyCount : (existing && existing.copied ? 1 : 0), ts: Date.now() });
              // Trim to 10
              const trimmed = filtered.slice(0, 10);
              writeRecent(trimmed);
              return trimmed;
            }
            function markCopied(pw) {
              if (!isStorageAllowed()) { return []; }
              const list = readRecent();
              const updated = list.map(item => {
                if (!item) return item;
                if (item.value === pw) {
                  const current = typeof item.copyCount === 'number' ? item.copyCount : (item.copied ? 1 : 0);
                  return { ...item, copied: true, copyCount: current + 1 };
                }
                return item;
              });
              writeRecent(updated);
              return updated;
            }
            function getCopyLabel(copyCount) {
              const labels = [
                'Copied',
                'Double Copy!',
                'Triple Copy!',
                'Synergizing!!',
                'Scaling Up!!',
                'Mega Copy!!',
                'Unstoppable!!',
                'Disrupting!!',
                'Crushing It!!!',
                'Thought Leader!!!'
              ];
              if (!copyCount || copyCount < 1) return '';
              if (copyCount >= labels.length) return labels[labels.length - 1];
              return labels[copyCount - 1];
            }
            function renderRecent() {
              if (!recentListEl) return;
              const list = readRecent();
              recentListEl.innerHTML = '';
              list.forEach(item => {
                const li = document.createElement('li');
                li.className = 'recent-item';
                li.setAttribute('data-pw', item.value);
                const pwSpan = document.createElement('span');
                pwSpan.className = 'pw';
                pwSpan.textContent = item.value;
                pwSpan.setAttribute('role', 'button');
                pwSpan.setAttribute('tabindex', '0');
                pwSpan.setAttribute('data-pw', item.value);
                const pill = document.createElement('span');
                const count = typeof item.copyCount === 'number' ? item.copyCount : (item.copied ? 1 : 0);
                const label = getCopyLabel(count);
                if (label) {
                  pill.className = 'copied-pill' + (label === 'Thought Leader!!!' ? ' godlike' : '');
                  pill.textContent = label;
                }
                li.appendChild(pwSpan);
                if (label) li.appendChild(pill);
                recentListEl.appendChild(li);
              });
            }

            function clearHistory() {
              if (!isStorageAllowed()) { return; }
              try { localStorage.removeItem(RECENT_KEY); } catch (e) {}
              renderRecent();
            }

            // --- Password Analysis (zxcvbn) ---
            function isAnalysisEnabled() {
              try { return localStorage.getItem('analysis_enabled') === '1'; } catch (e) { return false; }
            }
            function loadZxcvbn(cb) {
              if (typeof zxcvbn === 'function') { cb(); return; }
              if (window._zxcvbnLoading) { (window._zxcvbnQueue = window._zxcvbnQueue || []).push(cb); return; }
              window._zxcvbnLoading = true;
              const s = document.createElement('script');
              s.src = '/zxcvbn.js';
              s.onload = () => { cb(); (window._zxcvbnQueue || []).forEach(f => f()); window._zxcvbnQueue = []; };
              document.head.appendChild(s);
            }
            function updateStrengthBar(pw) {
              if (!strengthBarContainer) return;
              if (!isAnalysisEnabled() || !pw) { strengthBarContainer.style.display = 'none'; return; }
              loadZxcvbn(() => {
                const result = zxcvbn(pw);
                const score = result.score;
                const labels = ['Very Weak', 'Weak', 'Fair', 'Strong', 'Very Strong'];
                const colors = ['#c62828', '#e65100', '#f9a825', '#558b2f', '#2e7d32'];
                const color = colors[score];
                strengthBarContainer.style.display = '';
                const segments = strengthBarContainer.querySelectorAll('.strength-segment');
                segments.forEach((seg, i) => { seg.style.background = i <= score ? color : ''; });
                if (strengthLabel) { strengthLabel.textContent = labels[score]; strengthLabel.style.color = color; }
              });
            }

            // --- Event Listeners ---
            if (passwordElement) { passwordElement.addEventListener('click', () => {
              if (navigator.clipboard && window.isSecureContext) {
                const pw = passwordElement.textContent;
                if (!pw || passwordElement.getAttribute('data-placeholder') === '1') { return; }
                navigator.clipboard.writeText(pw)
                  .then(() => { showToast(); upsertRecentPassword(pw); markCopied(pw); renderRecent(); })
                  .catch(err => console.error('Failed to copy: ', err));
              } else { console.warn('Clipboard API unavailable.'); }
            }); }
            if (infoButton) { infoButton.addEventListener('click', showInfoWindow); }
            if (infoCloseButton) { infoCloseButton.addEventListener('click', closeInfoWindow); }
            if (apiButton) { apiButton.addEventListener('click', showApiWindow); }
            if (apiCloseButton) { apiCloseButton.addEventListener('click', closeApiWindow); }
            if (themeToggle) { themeToggle.addEventListener('click', toggleTheme); }
            if (menuButton && menuDropdown) {
              menuButton.addEventListener('click', () => {
                const isOpen = menuDropdown.style.display === 'block';
                menuDropdown.style.display = isOpen ? 'none' : 'block';
              });
              // Click outside to close
              document.addEventListener('click', (e) => {
                if (!menuDropdown.contains(e.target) && !menuButton.contains(e.target)) {
                  menuDropdown.style.display = 'none';
                }
              });
            }
            if (localToggle) {
              localToggle.addEventListener('change', () => {
                const oneYear = 60 * 60 * 24 * 365;
                if (!localToggle.checked) {
                  document.cookie = 'local=0; Max-Age=' + oneYear + '; Path=/';
                  window.location.reload();
                } else {
                  document.cookie = 'local=1; Max-Age=' + oneYear + '; Path=/';
                  if (typeof window.generateLocalPassword === 'function') { window.generateLocalPassword(); }
                }
              });
            }
            // Mode tab: Simple / Advanced
            function setMode(mode) {
              const oneYear = 60 * 60 * 24 * 365;
              document.cookie = 'mode=' + mode + '; Max-Age=' + oneYear + '; Path=/';
              const isAdvanced = mode === 'advanced';
              if (modeSimpleBtn) { modeSimpleBtn.classList.toggle('active', !isAdvanced); modeSimpleBtn.setAttribute('aria-pressed', String(!isAdvanced)); }
              if (modeAdvancedBtn) { modeAdvancedBtn.classList.toggle('active', isAdvanced); modeAdvancedBtn.setAttribute('aria-pressed', String(isAdvanced)); }
              if (simpleModePanel) simpleModePanel.style.display = isAdvanced ? 'none' : '';
              if (advancedModePanel) advancedModePanel.style.display = isAdvanced ? '' : 'none';
              const isStrong = strengthSelect && strengthSelect.value !== 'secure';
              if (wordCountSection) wordCountSection.style.display = (!isAdvanced && isStrong) ? '' : 'none';
              if (maxLengthSection) maxLengthSection.style.display = (!isAdvanced && isStrong) ? '' : 'none';
              if (localToggle && localToggle.checked) {
                if (typeof window.generateLocalPassword === 'function') window.generateLocalPassword();
              } else {
                window.location.reload();
              }
            }
            if (modeSimpleBtn) modeSimpleBtn.addEventListener('click', () => setMode('simple'));
            if (modeAdvancedBtn) modeAdvancedBtn.addEventListener('click', () => setMode('advanced'));

            function setAdvSubmode(sub) {
              const oneYear = 60 * 60 * 24 * 365;
              document.cookie = 'adv_sub=' + sub + '; Max-Age=' + oneYear + '; Path=/';
              const isRandom = sub === 'random', isFormat = sub === 'format', isDiceware = sub === 'diceware';
              if (advSubRandomBtn) { advSubRandomBtn.classList.toggle('active', isRandom); advSubRandomBtn.setAttribute('aria-pressed', String(isRandom)); }
              if (advSubFormatBtn) { advSubFormatBtn.classList.toggle('active', isFormat); advSubFormatBtn.setAttribute('aria-pressed', String(isFormat)); }
              if (advSubDicewareBtn) { advSubDicewareBtn.classList.toggle('active', isDiceware); advSubDicewareBtn.setAttribute('aria-pressed', String(isDiceware)); }
              if (advRandomPanel) advRandomPanel.style.display = isRandom ? '' : 'none';
              if (advFormatPanel) advFormatPanel.style.display = isFormat ? '' : 'none';
              if (advDicewarePanel) advDicewarePanel.style.display = isDiceware ? '' : 'none';
              if (localToggle && localToggle.checked) {
                if (typeof window.generateLocalPassword === 'function') window.generateLocalPassword();
              } else { window.location.reload(); }
            }
            if (advSubRandomBtn) advSubRandomBtn.addEventListener('click', () => setAdvSubmode('random'));
            if (advSubFormatBtn) advSubFormatBtn.addEventListener('click', () => setAdvSubmode('format'));
            if (advSubDicewareBtn) advSubDicewareBtn.addEventListener('click', () => setAdvSubmode('diceware'));

            if (strengthSelect) {
              strengthSelect.addEventListener('change', () => {
                const oneYear = 60 * 60 * 24 * 365;
                const v = strengthSelect.value === 'secure' ? 'secure' : 'strong';
                document.cookie = 'strength=' + v + '; Max-Age=' + oneYear + '; Path=/';
                const isStrong = v === 'strong';
                if (wordCountSection) wordCountSection.style.display = isStrong ? '' : 'none';
                if (maxLengthSection) maxLengthSection.style.display = isStrong ? '' : 'none';
                if (localToggle && localToggle.checked) {
                  if (typeof window.generateLocalPassword === 'function') { window.generateLocalPassword(); }
                } else {
                  window.location.reload();
                }
              });
            }

            function saveAdvSetting(name, input, min, max) {
              if (!input) return;
              input.addEventListener('change', () => {
                const val = Math.min(max, Math.max(min, parseInt(input.value, 10) || 0));
                input.value = val;
                const oneYear = 60 * 60 * 24 * 365;
                document.cookie = name + '=' + val + '; Max-Age=' + oneYear + '; Path=/';
                if (localToggle && localToggle.checked) {
                  if (typeof window.generateLocalPassword === 'function') window.generateLocalPassword();
                } else {
                  window.location.reload();
                }
              });
            }
            saveAdvSetting('adv_rand_len', advRandLenInput, 4, 128);
            saveAdvSetting('adv_rand_minlet', advRandMinLetInput, 0, 20);
            saveAdvSetting('adv_rand_minnum', advRandMinNumInput, 0, 20);
            saveAdvSetting('adv_rand_minsym', advRandMinSymInput, 0, 20);
            saveAdvSetting('adv_dw_count', advDwCountInput, 2, 10);
            function regen() { if (localToggle && localToggle.checked) { if (typeof window.generateLocalPassword === 'function') window.generateLocalPassword(); } else { window.location.reload(); } }
            if (advRandUpperToggle) {
              advRandUpperToggle.addEventListener('change', () => {
                const oneYear = 60 * 60 * 24 * 365;
                document.cookie = 'adv_rand_upper=' + (advRandUpperToggle.checked ? '1' : '0') + '; Max-Age=' + oneYear + '; Path=/';
                regen();
              });
            }
            if (advFormatInput) {
              advFormatInput.addEventListener('change', () => {
                const oneYear = 60 * 60 * 24 * 365;
                document.cookie = 'adv_fmt=' + encodeURIComponent(advFormatInput.value.trim()) + '; Max-Age=' + oneYear + '; Path=/';
                regen();
              });
            }
            if (advDwSepInput) {
              advDwSepInput.addEventListener('change', () => {
                const oneYear = 60 * 60 * 24 * 365;
                document.cookie = 'adv_dw_sep=' + encodeURIComponent(advDwSepInput.value) + '; Max-Age=' + oneYear + '; Path=/';
                regen();
              });
            }
            if (noAmbigToggle) {
              noAmbigToggle.addEventListener('change', () => {
                const oneYear = 60 * 60 * 24 * 365;
                document.cookie = 'noambig=' + (noAmbigToggle.checked ? '1' : '0') + '; Max-Age=' + oneYear + '; Path=/';
                if (localToggle && localToggle.checked) {
                  if (typeof window.generateLocalPassword === 'function') window.generateLocalPassword();
                } else {
                  window.location.reload();
                }
              });
            }
            if (maxLengthInput) {
              maxLengthInput.addEventListener('change', () => {
                const val = parseInt(maxLengthInput.value, 10);
                if (isNaN(val) || val < 8) { maxLengthInput.value = 8; return; }
                if (val > 128) { maxLengthInput.value = 128; return; }
                const oneYear = 60 * 60 * 24 * 365;
                document.cookie = 'maxlen=' + val + '; Max-Age=' + oneYear + '; Path=/';
                if (localToggle && localToggle.checked) {
                  if (typeof window.generateLocalPassword === 'function') { window.generateLocalPassword(); }
                } else {
                  window.location.reload();
                }
              });
            }
            if (wordCountSelect) {
              wordCountSelect.addEventListener('change', () => {
                const oneYear = 60 * 60 * 24 * 365;
                const v = wordCountSelect.value === '1' ? '1' : '2';
                document.cookie = 'wordcount=' + v + '; Max-Age=' + oneYear + '; Path=/';
                if (localToggle && localToggle.checked) {
                  if (typeof window.generateLocalPassword === 'function') { window.generateLocalPassword(); }
                } else {
                  window.location.reload();
                }
              });
            }
            if (storageToggle) {
              storageToggle.addEventListener('change', () => {
                try {
                  if (storageToggle.checked) {
                    localStorage.setItem('allow_storage', '1');
                    if (passwordElement) { upsertRecentPassword(passwordElement.textContent); }
                  } else {
                    localStorage.removeItem('allow_storage');
                  }
                } catch (e) {}
                renderRecent();
                if (clearHistoryBtn) { clearHistoryBtn.disabled = !isStorageAllowed(); }
              });
            }
            if (clearHistoryBtn) {
              clearHistoryBtn.addEventListener('click', clearHistory);
            }
            if (analysisToggle) {
              analysisToggle.addEventListener('change', () => {
                try { localStorage.setItem('analysis_enabled', analysisToggle.checked ? '1' : '0'); } catch (e) {}
                if (analysisToggle.checked) {
                  const pw = passwordElement ? passwordElement.textContent.trim() : '';
                  updateStrengthBar(pw);
                } else {
                  if (strengthBarContainer) strengthBarContainer.style.display = 'none';
                }
              });
            }
            // Event delegation for clicking recent passwords
            if (recentListEl) {
              const handlePwAction = (pw) => {
                if (!pw) return;
                if (navigator.clipboard && window.isSecureContext) {
                  navigator.clipboard.writeText(pw)
                    .then(() => { showToast(); markCopied(pw); renderRecent(); })
                    .catch(err => console.error('Failed to copy: ', err));
                } else {
                  console.warn('Clipboard API unavailable.');
                }
              };
              recentListEl.addEventListener('click', (e) => {
                const target = e.target;
                const pw = target.getAttribute && target.getAttribute('data-pw') || target.closest && target.closest('.recent-item') && target.closest('.recent-item').getAttribute('data-pw');
                if (pw) handlePwAction(pw);
              });
              recentListEl.addEventListener('keydown', (e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                  const target = e.target;
                  const pw = target.getAttribute && target.getAttribute('data-pw');
                  if (pw) { e.preventDefault(); handlePwAction(pw); }
                }
              });
            }
            document.addEventListener('keydown', function(event) {
              const target = event.target;
              const tag = target && target.tagName ? target.tagName.toLowerCase() : '';
              const isTyping = (tag === 'input' || tag === 'textarea' || tag === 'select') || (target && target.isContentEditable);
              const isInteractiveTag = (tag === 'button' || tag === 'a' || tag === 'label' || tag === 'summary');
              const isAriaButton = target && target.getAttribute && target.getAttribute('role') === 'button';

              // ESC: close dialogs/menus if open
              if (event.key === 'Escape') {
                let closed = false;
                if (infoWindow && infoWindow.style.display === 'block') { closeInfoWindow(); closed = true; }
                if (apiWindow && apiWindow.style.display === 'block') { closeApiWindow(); closed = true; }
                if (menuDropdown && menuDropdown.style.display === 'block') { menuDropdown.style.display = 'none'; closed = true; }
                if (closed) { event.preventDefault(); }
                return; // Do not process other shortcuts on this key
              }

              // Do not hijack keys while typing or on interactive controls
              if (isTyping || isInteractiveTag || isAriaButton) { return; }

              // SPACE: regenerate password
              if (event.key === ' ') {
                event.preventDefault();
                try {
                  if (typeof window.generateLocalPassword === 'function' && localToggle && localToggle.checked) {
                    window.generateLocalPassword();
                  } else {
                    window.location.reload();
                  }
                } catch (e) { console.error(e); }
                return;
              }

              // ENTER: copy current password (avoid conflicting with recent list item handlers)
              if (event.key === 'Enter') {
                if (!passwordElement) return;
                // If focused within a recent item, let its handler run
                if (recentListEl && ((target && target.getAttribute && target.getAttribute('data-pw')) || (target && target.closest && target.closest('.recent-item')))) {
                  return;
                }
                const pw = passwordElement.textContent;
                if (!pw || passwordElement.getAttribute('data-placeholder') === '1') { return; }
                event.preventDefault();
                if (navigator.clipboard && window.isSecureContext) {
                  navigator.clipboard.writeText(pw)
                    .then(() => { showToast(); upsertRecentPassword(pw); markCopied(pw); renderRecent(); })
                    .catch(err => console.error('Failed to copy: ', err));
                }
              }
            });

            // --- Initialization ---
            const defaultThemeFromServer = '${DEFAULT_THEME}'; let savedTheme = null;
            try { savedTheme = localStorage.getItem('theme'); } catch (e) { console.warn("LocalStorage not available."); }
            const initialTheme = savedTheme ? savedTheme : defaultThemeFromServer;
            applyTheme(initialTheme);
            // Remove pre-dark flag after applying theme
            document.documentElement.classList.remove('pre-dark');

            // Cache the freshly generated password (server-side mode) and render
            if (passwordElement) {
              if (passwordElement.textContent && passwordElement.getAttribute('data-placeholder') !== '1' && isStorageAllowed()) { upsertRecentPassword(passwordElement.textContent); }
              if (storageToggle) { storageToggle.checked = isStorageAllowed(); }
              if (clearHistoryBtn) { clearHistoryBtn.disabled = !isStorageAllowed(); }
              renderRecent();
            }

            // Expose local generation when enabled
            window.generateLocalPassword = async function() {
              try {
                const mod = await import('/words.js?v=${WORDS_VERSION}');
                const words = mod.words || [];
                const symbols = mod.symbols || [];
                function getRandomInt(max) { const rb = new Uint32Array(1); crypto.getRandomValues(rb); if (max <= 0) return 0; return rb[0] % max; }
                function getCookie(name) {
                  try {
                    const kv = document.cookie.split(';').map(p => p.trim());
                    for (const part of kv) { if (part.startsWith(name + '=')) { return part.substring(name.length + 1); } }
                  } catch (e) {}
                  return null;
                }
                const mode = getCookie('mode') || 'simple';
                const strength = getCookie('strength') === 'secure' ? 'secure' : 'strong';
                const rawMaxLen = parseInt(getCookie('maxlen') || '', 10);
                const maxLen = (!isNaN(rawMaxLen) && rawMaxLen >= 8) ? rawMaxLen : ${MAX_PASSWORD_LENGTH};
                const wordCount = getCookie('wordcount') === '1' ? 1 : ${WORD_COUNT};
                const sortedW = [...words].sort((a, b) => a.length - b.length);
                const filteredW = (() => { const maxWL = Math.floor((maxLen - 5) / wordCount); const pool = sortedW.filter(w => w.length <= maxWL); return pool.length ? pool : sortedW; })();
                function getRandomWord() { if (!filteredW.length) return 'WORD_ERR'; return filteredW[getRandomInt(filteredW.length)]; }
                function getRandomSymbol() { if (!symbols.length) return 'SYM_ERR'; return symbols[getRandomInt(symbols.length)]; }
                function getRandomNumberString(length) { if (length <= 0) return ''; const randomBytes = new Uint8Array(length); crypto.getRandomValues(randomBytes); return Array.from(randomBytes).map(b => b % 10).join(''); }
                let pw = '';
                if (mode === 'advanced') {
                  const _naVal = getCookie('noambig'); const noAmbig = _naVal === null ? true : _naVal === '1';
                  const AMBIG_SET = new Set(['0','O','o','1','l','I','i']);
                  const filterAmbig = s => s.split('').filter(c => !AMBIG_SET.has(c)).join('');
                  const advSub = getCookie('adv_sub') || 'random';
                  if (advSub === 'format') {
                    const rawFmt = getCookie('adv_fmt');
                    const fmt = (rawFmt !== null && rawFmt !== '') ? decodeURIComponent(rawFmt) : '%rw%rw%rs%rn{4}';
                    const ALNUM = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
                    const NON_AMBIG_C = 'abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789';
                    const TOKS = ['rna', 'ra', 'rn', 'rw', 'rs'];
                    const GEN = { rn: () => String(getRandomInt(10)), ra: () => ALNUM[getRandomInt(ALNUM.length)], rna: () => NON_AMBIG_C[getRandomInt(NON_AMBIG_C.length)], rw: () => words[getRandomInt(words.length)] || '', rs: () => symbols[getRandomInt(symbols.length)] || '' };
                    let out = '', fi = 0;
                    while (fi < fmt.length) {
                      if (fmt[fi] === '%') {
                        let matched = false;
                        for (const tok of TOKS) {
                          if (fmt.startsWith(tok, fi + 1)) {
                            let rep = 1, j = fi + 1 + tok.length;
                            if (j < fmt.length && fmt[j] === '{') {
                              let k = j + 1, ns = '';
                              while (k < fmt.length && fmt[k] >= '0' && fmt[k] <= '9') { ns += fmt[k++]; }
                              if (ns && k < fmt.length && fmt[k] === '}') { rep = parseInt(ns, 10); j = k + 1; }
                            }
                            for (let r = 0; r < rep; r++) out += GEN[tok]();
                            fi = j; matched = true; break;
                          }
                        }
                        if (!matched) { out += fmt[fi++]; }
                      } else { out += fmt[fi++]; }
                    }
                    pw = out;
                  } else if (advSub === 'diceware') {
                    const dwCount = Math.min(10, Math.max(2, parseInt(getCookie('adv_dw_count') || '', 10) || 5));
                    const rawSep = getCookie('adv_dw_sep');
                    const dwSep = rawSep !== null ? decodeURIComponent(rawSep) : '-';
                    const dwWords = [];
                    for (let i = 0; i < dwCount; i++) dwWords.push(words[getRandomInt(words.length)]);
                    pw = dwWords.join(dwSep);
                  } else {
                    const randLen = Math.min(128, Math.max(4, parseInt(getCookie('adv_rand_len') || '', 10) || 16));
                    const minSym = Math.min(20, Math.max(0, parseInt(getCookie('adv_rand_minsym') || '', 10) || 1));
                    const minNum = Math.min(20, Math.max(0, parseInt(getCookie('adv_rand_minnum') || '', 10) || 1));
                    const minLet = Math.min(20, Math.max(0, parseInt(getCookie('adv_rand_minlet') || '', 10) || 8));
                    const _upVal = getCookie('adv_rand_upper'); const upper = _upVal === null ? true : _upVal === '1';
                    const lower = 'abcdefghijklmnopqrstuvwxyz';
                    const upperL = upper ? 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' : '';
                    let letters = noAmbig ? filterAmbig(lower + upperL) : (lower + upperL);
                    if (!letters.length) letters = lower;
                    const nums = noAmbig ? '23456789' : '0123456789';
                    const syms = '!@#$%^&*';
                    const charset = letters + nums + syms;
                    const chars = [];
                    for (let i = 0; i < minLet; i++) chars.push(letters[getRandomInt(letters.length)]);
                    for (let i = 0; i < minNum; i++) chars.push(nums[getRandomInt(nums.length)]);
                    for (let i = 0; i < minSym; i++) chars.push(syms[getRandomInt(syms.length)]);
                    while (chars.length < randLen) chars.push(charset[getRandomInt(charset.length)]);
                    for (let i = chars.length - 1; i > 0; i--) { const j = getRandomInt(i + 1); const tmp = chars[i]; chars[i] = chars[j]; chars[j] = tmp; }
                    pw = chars.join('');
                  }
                } else if (strength === 'secure') {
                  const charset = '23456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz!@#$%^&*';
                  const symbolsOnly = '!@#$%^&*';
                  const digitsOnly = '23456789';
                  const secureLen = Math.min(24, maxLen);
                  const out = [];
                  const bytes = new Uint8Array(secureLen);
                  crypto.getRandomValues(bytes);
                  const base = charset.length;
                  let hasSymbol = false;
                  let hasDigit = false;
                  for (let i = 0; i < secureLen; i++) {
                    const ch = charset[bytes[i] % base];
                    if (symbolsOnly.indexOf(ch) !== -1) hasSymbol = true;
                    if (digitsOnly.indexOf(ch) !== -1) hasDigit = true;
                    out.push(ch);
                  }
                  if (!hasSymbol) {
                    const idxBuf = new Uint8Array(1); crypto.getRandomValues(idxBuf);
                    const replaceIdx = idxBuf[0] % out.length;
                    const symBuf = new Uint8Array(1); crypto.getRandomValues(symBuf);
                    out[replaceIdx] = symbolsOnly[symBuf[0] % symbolsOnly.length];
                  }
                  if (!hasDigit) {
                    const idxBuf2 = new Uint8Array(1); crypto.getRandomValues(idxBuf2);
                    const replaceIdx2 = idxBuf2[0] % out.length;
                    const digBuf = new Uint8Array(1); crypto.getRandomValues(digBuf);
                    out[replaceIdx2] = digitsOnly[digBuf[0] % digitsOnly.length];
                  }
                  pw = out.join('');
                } else {
                  let attempts = 0;
                  do {
                    let wordPart = '';
                    for (let i = 0; i < wordCount; i++) wordPart += getRandomWord();
                    pw = wordPart + getRandomSymbol() + getRandomNumberString(4);
                    attempts++;
                  } while (pw.length > maxLen && attempts < 200);
                }
                if (passwordElement) {
                  const parts = [];
                  for (let i = 0; i < pw.length; i++) {
                    const ch = pw[i];
                    if (/[0-9]/.test(ch)) { parts.push('<span class="char-num">' + ch + '</span>'); continue; }
                    if (/[!@#\$%\^&\*]/.test(ch)) { parts.push('<span class="char-sym">' + ch + '</span>'); continue; }
                    parts.push(ch);
                  }
                  passwordElement.innerHTML = parts.join('');
                  passwordElement.removeAttribute('data-placeholder');
                }
                if (isStorageAllowed()) { upsertRecentPassword(pw); }
                renderRecent();
                updateStrengthBar(pw);
              } catch (e) {
                console.error('Local generation failed:', e);
              }
            }
            // Auto-generate on first load when local generation is enabled
            if (${effectiveGenerateLocally}) {
              try { window.generateLocalPassword(); } catch (e) { console.error(e); }
            }
            // Initialize analysis toggle state and run on server-side password if enabled
            if (analysisToggle) { analysisToggle.checked = isAnalysisEnabled(); }
            if (!${effectiveGenerateLocally} && isAnalysisEnabled() && passwordElement && passwordElement.textContent && passwordElement.getAttribute('data-placeholder') !== '1') {
              updateStrengthBar(passwordElement.textContent.trim());
            }

          })(); // End of IIFE
        </script>
      </body>
      </html>
    `; // End of HTML template literal

    // --- Return the Final Response ---
    return new Response(html, {
      headers: {
        'content-type': 'text/html;charset=UTF-8',
        'Content-Security-Policy': "default-src 'self'; font-src 'self' https://fonts.gstatic.com; style-src 'self' https://fonts.googleapis.com 'unsafe-inline'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; object-src 'none'; base-uri 'self';",
        'X-Content-Type-Options': 'nosniff',
        'X-Frame-Options': 'DENY',
        'Referrer-Policy': 'strict-origin-when-cross-origin',
        // 'Strict-Transport-Security': 'max-age=31536000; includeSubDomains; preload' // Uncomment if served over HTTPS
      },
    });
  }, // End of fetch handler
}; // End of export default