/**
 * Dynamic Breakout Router (Enterprise Edition with iOS Auto-Escape)
 * * DESIGN PHILOSOPHY:
 * Safely breakout of mobile in-app WebViews into native system browsers.
 * Features an automated Android Intent system and an iOS Download Handoff Exploit,
 * backed by deep-link shortcuts for secondary iOS browsers.
 */

// ==========================================
// 1. CONFIGURATION & STATE ENFORCEMENT
// ==========================================

const CONFIG = Object.freeze({
  TARGET_WEBSITE: "https://blog.pluse.name.ng", // Destination URL (HTTPS, no trailing slash)
  ESCAPE_PARAM: "__ios_escape"                // Trigger key for the iOS download exploit
});

const STRATEGY = Object.freeze({
  DIRECT: "DIRECT",
  ANDROID: "ANDROID",
  IOS: "IOS",
  DESKTOP: "DESKTOP"
});

const BROWSER = Object.freeze({
  CHROME: "CHROME",
  OPERA_MINI: "OPERA_MINI",
  SYSTEM_DEFAULT: "SYSTEM_DEFAULT"
});

const REGEX = Object.freeze({
  android: /Android/i,
  ios: /iPhone|iPad|iPod/i,
  pinterest: /Pinterest|Pinto/i,
  instagram: /Instagram/i,
  facebook: /FBAN|FBAV/i,
  operaMini: /Opera Mini|Presto/i,
  chrome: /Chrome|CriOS/i,
  webviewShared: /LinkedInApp|Twitter|Line|wv/i,
  androidVersion: /Version\/\d+\.\d+/i,
  safari: /Safari/i,
  webViewMeta: /WebView/i,
  protocolHttps: /^https?:\/\//i,
  htmlChars: /[&<>'"]/g
});


// ==========================================
// 2. ENTRY POINT (FETCH HANDLER)
// ==========================================

export default {
  // Added env and ctx for full Cloudflare runtime compliance
  async fetch(request, env, ctx) {
    try {
      validateConfig(request.url);

      const url = new URL(request.url);
      const path = url.pathname;
      
      // ----------------------------------------------------
      // iOS AUTO-ESCAPE INTERCEPTOR
      // ----------------------------------------------------
      if (url.searchParams.has(CONFIG.ESCAPE_PARAM)) {
        const cleanParams = new URLSearchParams(url.search);
        cleanParams.delete(CONFIG.ESCAPE_PARAM);
        
        const paramString = cleanParams.toString();
        const cleanSearch = paramString ? `?${paramString}` : '';
        const cleanPath = path === "/" ? "" : path;
        const finalDest = `${CONFIG.TARGET_WEBSITE}${cleanPath}${cleanSearch}`;
        
        validateDestination(finalDest, request.url);

        const handoffPayload = renderIOSHandoffPayload(finalDest);
        const headers = getHeaders('text/html; charset=utf-8');
        
        // This header forces iOS to delegate execution to Safari
        headers['Content-Disposition'] = 'attachment; filename="open_safari.html"';
        
        return new Response(handoffPayload, { headers });
      }

      // Standard parameter preservation
      const cleanPath = path === "/" ? "" : path;
      const destinationUrl = `${CONFIG.TARGET_WEBSITE}${cleanPath}${url.search}`;

      validateDestination(destinationUrl, request.url);

      const device = detectDevice(request);
      const strategy = getRedirectStrategy(device);

      // Fast-path direct redirects (307 Temporary Redirect prevents aggressive browser caching)
      if (strategy === STRATEGY.DIRECT || strategy === STRATEGY.DESKTOP) {
        return Response.redirect(destinationUrl, 307);
      }

      const nonce = generateNonce();

      if (strategy === STRATEGY.ANDROID) {
        const intentUrl = buildAndroidIntent(device.browser, destinationUrl);
        const htmlContent = renderAndroidPage(destinationUrl, intentUrl, nonce);
        
        return new Response(htmlContent, {
          headers: getHeaders('text/html; charset=utf-8', nonce)
        });
      }

      // iOS Strategy: Serves a manual UI but attempts an automatic background breakout
      if (strategy === STRATEGY.IOS) {
        const htmlContent = renderIOSPage(destinationUrl, request.url, nonce);
        
        return new Response(htmlContent, {
          headers: getHeaders('text/html; charset=utf-8', nonce)
        });
      }

      return Response.redirect(destinationUrl, 307);

    } catch (error) {
      console.error("Execution Exception:", error.message, error.stack);
      
      const errorHtml = renderErrorPage();
      return new Response(errorHtml, {
        status: 500,
        headers: getHeaders('text/html; charset=utf-8')
      });
    }
  }
};


// ==========================================
// 3. UTILITY & SECURITY HELPERS
// ==========================================

function validateConfig(requestUrl) {
  try {
    const targetObj = new URL(CONFIG.TARGET_WEBSITE);
    const reqObj = new URL(requestUrl);

    if (targetObj.protocol !== "https:") {
      throw new Error("TARGET_WEBSITE must use HTTPS protocol.");
    }
    if (targetObj.hostname === reqObj.hostname) {
      throw new Error("Routing loop risk: CONFIG.TARGET_WEBSITE matches current hostname.");
    }
  } catch (err) {
    throw new Error(`Configuration Error: ${err.message}`);
  }
}

function validateDestination(destinationUrl, requestUrl) {
  try {
    const destObj = new URL(destinationUrl);
    const reqObj = new URL(requestUrl);

    if (destObj.protocol !== "https:") {
      throw new Error("Destination must use secure HTTPS protocol.");
    }
    if (destObj.hostname === reqObj.hostname) {
      throw new Error("Destination loops back to routing engine.");
    }
  } catch (err) {
    throw new Error(`Destination Validation Failure: ${err.message}`);
  }
}

function escapeHtml(str) {
  if (!str) return "";
  return str.replace(REGEX.htmlChars, 
    tag => ({
      '&': '&amp;',
      '<': '&lt;',
      '>': '&gt;',
      "'": '&#39;',
      '"': '&quot;'
    }[tag] || tag)
  );
}

function generateNonce() {
  const buffer = new Uint8Array(16);
  crypto.getRandomValues(buffer);
  return btoa(String.fromCharCode(...buffer)).replace(/[^a-zA-Z0-9]/g, "");
}

function detectDevice(request) {
  const userAgent = request.headers.get('User-Agent') || '';
  const clientHintsPlatform = request.headers.get('Sec-CH-UA-Platform') || '';
  const fetchMetadataMode = request.headers.get('Sec-Fetch-Mode') || '';

  const isAndroid = REGEX.android.test(userAgent) || REGEX.android.test(clientHintsPlatform);
  const isIOS = REGEX.ios.test(userAgent) || REGEX.ios.test(clientHintsPlatform);
  
  const isPinterest = REGEX.pinterest.test(userAgent);
  const isInstagram = REGEX.instagram.test(userAgent);
  const isFacebook = REGEX.facebook.test(userAgent);
  const isOperaMini = REGEX.operaMini.test(userAgent);
  const isChrome = REGEX.chrome.test(userAgent) && !isOperaMini;

  const isWebView = isPinterest || isInstagram || isFacebook ||
                    REGEX.webviewShared.test(userAgent) ||
                    (isAndroid && REGEX.androidVersion.test(userAgent)) ||
                    (isIOS && !REGEX.safari.test(userAgent) && !isChrome) ||
                    (fetchMetadataMode === 'navigate' && REGEX.webViewMeta.test(userAgent));

  let detectedBrowser = BROWSER.SYSTEM_DEFAULT;
  if (isOperaMini) detectedBrowser = BROWSER.OPERA_MINI;
  else if (isChrome) detectedBrowser = BROWSER.CHROME;

  return {
    isAndroid,
    isIOS,
    isDesktop: !isAndroid && !isIOS,
    isWebView,
    browser: detectedBrowser
  };
}

function getRedirectStrategy(device) {
  if (!device.isWebView) {
    return device.isDesktop ? STRATEGY.DESKTOP : STRATEGY.DIRECT;
  }
  if (device.isAndroid) return STRATEGY.ANDROID;
  if (device.isIOS) return STRATEGY.IOS;
  
  return STRATEGY.DESKTOP;
}

function buildAndroidIntent(browser, destinationUrl) {
  const cleanUrl = destinationUrl.replace(REGEX.protocolHttps, '');
  const encodedFallback = encodeURIComponent(destinationUrl);

  if (browser === BROWSER.OPERA_MINI) {
    return `intent://${cleanUrl}#Intent;scheme=https;package=com.opera.mini.native;action=android.intent.action.VIEW;S.browser_fallback_url=${encodedFallback};end;`;
  }
  
  if (browser === BROWSER.CHROME) {
    return `intent://${cleanUrl}#Intent;scheme=https;package=com.android.chrome;action=android.intent.action.VIEW;S.browser_fallback_url=${encodedFallback};end;`;
  }

  return `intent://${cleanUrl}#Intent;scheme=https;action=android.intent.action.VIEW;S.browser_fallback_url=${encodedFallback};end;`;
}

function getHeaders(contentType, nonce = "") {
  const headers = {
    'Content-Type': contentType,
    'Cache-Control': 'no-store, no-cache, must-revalidate, max-age=0',
    'Referrer-Policy': 'no-referrer-when-downgrade',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Permissions-Policy': 'geolocation=(), camera=(), microphone=()'
  };

  if (nonce) {
    headers['Content-Security-Policy'] = `default-src 'self'; style-src 'unsafe-inline'; script-src 'nonce-${nonce}'; frame-src 'self'; img-src 'self' data:;`;
  } else {
    headers['Content-Security-Policy'] = "default-src 'self'; style-src 'unsafe-inline'; img-src 'self' data:;";
  }

  return headers;
}


// ==========================================
// 4. HTML TEMPLATES (ACCESSIBLE / SECURE)
// ==========================================

function renderIOSHandoffPayload(cleanDestinationUrl) {
  const safeDest = escapeHtml(cleanDestinationUrl);
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Redirecting...</title>
  <script>
    window.location.replace("${safeDest}");
  </script>
</head>
<body>
  <p>Redirecting to <a href="${safeDest}">${safeDest}</a>...</p>
</body>
</html>`;
}

function renderAndroidPage(destinationUrl, intentUrl, nonce) {
  const safeDest = escapeHtml(destinationUrl);
  const safeIntent = escapeHtml(intentUrl);

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Opening Link...</title>
  <style>
    body {
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Arial, sans-serif;
      text-align: center;
      margin: 0;
      padding: 40px 20px;
      background-color: #f9f9f9;
      color: #222;
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      min-height: 85vh;
    }
    .spinner {
      border: 4px solid #eaeaea;
      border-top: 4px solid #E60023;
      border-radius: 50%;
      width: 48px;
      height: 48px;
      animation: spin 0.8s linear infinite;
      margin-bottom: 24px;
    }
    @keyframes spin {
      0% { transform: rotate(0deg); }
      100% { transform: rotate(360deg); }
    }
    h1 {
      font-size: 22px;
      margin: 0 0 12px;
      font-weight: 700;
      color: #111;
    }
    p {
      color: #555;
      font-size: 16px;
      margin: 0 0 32px;
      max-width: 320px;
      line-height: 1.5;
    }
    .btn {
      display: inline-block;
      padding: 14px 28px;
      background-color: #E60023;
      color: #ffffff;
      text-decoration: none;
      border-radius: 30px;
      font-weight: bold;
      font-size: 16px;
      box-shadow: 0 4px 6px rgba(230, 0, 35, 0.2);
    }
    .btn:active {
      background-color: #b8001c;
    }
    .btn:focus {
      outline: 3px solid #111;
      outline-offset: 2px;
    }
    .noscript-container {
      margin-top: 20px;
      padding: 15px;
      border: 1px solid #ffccd5;
      background-color: #fff0f1;
      color: #d80027;
      border-radius: 8px;
      max-width: 320px;
    }
  </style>
</head>
<body id="router-payload" data-intent="${safeIntent}" data-fallback="${safeDest}">
  <main class="container" role="main" aria-live="polite">
    <div class="spinner" role="progressbar" aria-label="Loading page"></div>
    <h1>Opening in your browser</h1>
    <p>Opening outside this app to provide a much faster and secure browsing experience.</p>
    <a href="${safeDest}" class="btn" aria-label="Tap to open manually if you are not redirected automatically">Tap to open manually</a>
    
    <noscript>
      <div class="noscript-container" role="alert">
        <strong>JavaScript Required:</strong> Automatic routing is unavailable. Please click the button above to continue manually.
      </div>
    </noscript>
  </main>

  <script nonce="${nonce}">
    document.addEventListener("DOMContentLoaded", () => {
      const payload = document.getElementById("router-payload");
      if (!payload) return;

      const intent = payload.getAttribute("data-intent");
      const fallback = payload.getAttribute("data-fallback");

      if (intent) {
        window.location.href = intent;
      }
      
      setTimeout(() => {
        if (fallback) {
          window.location.href = fallback;
        }
      }, 1200);
    });
  </script>
</body>
</html>`;
}

function renderIOSPage(destinationUrl, requestUrl, nonce) {
  const safeDest = escapeHtml(destinationUrl);
  
  const escapeObj = new URL(requestUrl);
  escapeObj.searchParams.set(CONFIG.ESCAPE_PARAM, "1");
  const safeEscapeUrl = escapeHtml(escapeObj.toString());

  const chromeDeepLink = escapeHtml(destinationUrl.replace(REGEX.protocolHttps, 'googlechromes://'));
  const firefoxDeepLink = escapeHtml(`firefox://open-url?url=${encodeURIComponent(destinationUrl)}`);
  const edgeDeepLink = escapeHtml(destinationUrl.replace(REGEX.protocolHttps, 'microsoft-edge-https://'));

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no">
  <title>Open in Safari</title>
  <style>
    body {
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Arial, sans-serif;
      background-color: #0c0c0c;
      color: #ffffff;
      text-align: center;
      margin: 0;
      padding: 16px;
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      min-height: 94vh;
    }
    .card {
      background: #1a1a1a;
      border-radius: 24px;
      padding: 28px 20px;
      width: 100%;
      max-width: 350px;
      box-shadow: 0 12px 32px rgba(0,0,0,0.5);
      border: 1px solid #2d2d2d;
      box-sizing: border-box;
    }
    .icon {
      font-size: 40px;
      margin-bottom: 16px;
    }
    h1 {
      font-size: 20px;
      margin: 0 0 14px 0;
      font-weight: 700;
      letter-spacing: -0.5px;
    }
    ol {
      text-align: left;
      padding-left: 20px;
      margin: 0 0 24px 0;
      line-height: 1.5;
      color: #d1d1d1;
      font-size: 14px;
    }
    li {
      margin-bottom: 10px;
    }
    li strong {
      color: #ffffff;
    }
    .btn-primary {
      display: block;
      padding: 14px;
      background-color: #E60023;
      color: #ffffff;
      text-decoration: none;
      border-radius: 30px;
      font-weight: bold;
      font-size: 15px;
      margin-bottom: 12px;
    }
    .btn-primary:active {
      background-color: #b8001c;
    }
    .divider {
      display: flex;
      align-items: center;
      text-align: center;
      color: #555;
      font-size: 11px;
      margin: 18px 0;
      text-transform: uppercase;
      font-weight: bold;
      letter-spacing: 1px;
    }
    .divider::before, .divider::after {
      content: '';
      flex: 1;
      border-bottom: 1px solid #2d2d2d;
    }
    .divider:not(:empty)::before {
      margin-right: .5em;
    }
    .divider:not(:empty)::after {
      margin-left: .5em;
    }
    .alternative-grid {
      display: grid;
      grid-template-columns: repeat(3, 1fr);
      gap: 8px;
      margin-bottom: 16px;
    }
    .btn-alt {
      background: #2a2a2a;
      border: 1px solid #3d3d3d;
      color: #eaeaea;
      padding: 10px 4px;
      border-radius: 12px;
      font-size: 12px;
      font-weight: 600;
      text-decoration: none;
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
    }
    .btn-alt:active {
      background: #333333;
    }
    .alt-icon {
      font-size: 16px;
      margin-bottom: 4px;
    }
    .footer-tip {
      color: #777;
      font-size
            font-size: 11px;
      margin-top: 16px;
      line-height: 1.4;
    }
  </style>
</head>
<body>
  <main class="card" role="main">
    <div class="icon" aria-hidden="true">🧭</div>
    <h1>Open in Safari</h1>
    
    <ol>
      <li>Tap the <strong>...</strong> icon at the top right (or bottom right)</li>
      <li>Select <strong>Open in Browser</strong> or <strong>Open in System Browser</strong></li>
    </ol>
    
    <a href="${safeDest}" class="btn-primary" aria-label="Continue to target website">Tap here if already in Safari</a>
    
    <div class="divider">Or Try Direct Links</div>
    
    <div class="alternative-grid" aria-label="Alternative browser links">
      <a href="${chromeDeepLink}" class="btn-alt">
        <span class="alt-icon" aria-hidden="true">🔵</span>Chrome
      </a>
      <a href="${firefoxDeepLink}" class="btn-alt">
        <span class="alt-icon" aria-hidden="true">🦊</span>Firefox
      </a>
      <a href="${edgeDeepLink}" class="btn-alt">
        <span class="alt-icon" aria-hidden="true">🌊</span>Edge
      </a>
    </div>
    
    <div class="footer-tip">
      We are routing you outside of this app to ensure a secure, fast, and feature-rich browsing experience.
    </div>
  </main>

  <iframe id="ios-escape-frame" style="display:none;" sandbox="allow-scripts allow-top-navigation allow-downloads"></iframe>

  <script nonce="${nonce}">
    document.addEventListener("DOMContentLoaded", () => {
      // Attempt the automatic background escape
      setTimeout(() => {
        const frame = document.getElementById('ios-escape-frame');
        if (frame) {
          // Trigger the breakout payload
          frame.src = "${safeEscapeUrl}";
        } else {
          // Fallback if iframe fails to render
          window.location.assign("${safeEscapeUrl}");
        }
      }, 800);
    });
  </script>
</body>
</html>`;
}

function renderErrorPage() {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Routing Error</title>
  <style>
    body {
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      text-align: center;
      padding: 40px 20px;
      background-color: #f9f9f9;
      color: #333;
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      height: 80vh;
      margin: 0;
    }
    .error-container {
      background: #fff;
      padding: 30px;
      border-radius: 12px;
      box-shadow: 0 4px 12px rgba(0,0,0,0.1);
      max-width: 400px;
      width: 100%;
      border-top: 4px solid #d80027;
    }
    h1 {
      color: #d80027;
      margin-top: 0;
      font-size: 24px;
    }
    p {
      color: #666;
      line-height: 1.5;
      margin-bottom: 20px;
    }
    .btn {
      display: inline-block;
      padding: 10px 20px;
      background-color: #333;
      color: #fff;
      text-decoration: none;
      border-radius: 6px;
      font-weight: 500;
    }
    .btn:active {
      background-color: #111;
    }
  </style>
</head>
<body>
  <div class="error-container">
    <h1>Routing Error</h1>
    <p>We encountered an unexpected problem while trying to securely route your connection. Please go back and try again.</p>
    <a href="javascript:history.back()" class="btn">Go Back</a>
  </div>
</body>
</html>`;
}

