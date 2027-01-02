// Zero-dependency embedded Web Console for @thinkseek/mobile-sandbox (GET /ui).
// Single-source HTML template shared with the Rust gateway (`src/ui_console.html`).

import fs from "node:fs";

const UI_CONSOLE_TEMPLATE = fs.readFileSync(new URL("./ui_console.html", import.meta.url), "utf8");

export function renderUiConsoleHtml({ title = "Mobile Sandbox · 5-OS Live Fleet" } = {}) {
  const safeTitle = String(title || "Mobile Sandbox")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
  return UI_CONSOLE_TEMPLATE.replace(/<title>[^<]*<\/title>/, `<title>${safeTitle}</title>`);
}
