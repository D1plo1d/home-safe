// What this browser calls itself, for the person to recognize.
export function browserName(agent = navigator.userAgent) {
  if (window.homeSecureHost) return window.homeSecureHost.name;
  const on = /iPhone/.test(agent) ? "iPhone" : /iPad/.test(agent) || (/Macintosh/.test(agent) && navigator.maxTouchPoints > 1) ? "iPad"
    : /Android/.test(agent) ? "Android" : /CrOS/.test(agent) ? "Chromebook" : /Macintosh/.test(agent) ? "Mac"
      : /Windows/.test(agent) ? "Windows" : /Linux/.test(agent) ? "Linux" : "";
  const which = /Edg\w*\//.test(agent) ? "Edge" : /Firefox\/|FxiOS\//.test(agent) ? "Firefox" : /SamsungBrowser\//.test(agent) ? "Samsung Internet"
    : /Chrome\/|CriOS\//.test(agent) ? "Chrome" : /Safari\//.test(agent) ? "Safari" : "A browser";
  return on ? `${which} on ${on}` : which;
}
