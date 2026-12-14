// Build-time math: renders $..$ and $$..$$ in public/**/*.html with KaTeX, so readers get no JS.
// Run after `zola build`. Skips <pre>, <code>, <script>, <style>. Adds KaTeX CSS only to pages with math.
import katex from "katex";
import { readdirSync, readFileSync, writeFileSync, cpSync } from "node:fs";
import { join, relative, sep } from "node:path";

const OUT = "public";
const SKIP = /<(pre|code|script|style)\b[\s\S]*?<\/\1>/gi;
const ENT = { "&amp;": "&", "&lt;": "<", "&gt;": ">", "&quot;": '"', "&#39;": "'", "&#x27;": "'" };
const decode = (s) => s.replace(/&(amp|lt|gt|quot|#39|#x27);/g, (m) => ENT[m]);
// $$..$$ first; then $..$ with non-space inside and no digit right after the closing $ (avoids prices)
const MATH = /\$\$([\s\S]+?)\$\$|(?<![\\$])\$(?!\s)((?:[^$\n\\]|\\.)+?)(?<!\s)\$(?!\d)/g;

const render = (tex, displayMode) =>
  katex.renderToString(decode(tex).replace(/<br\s*\/?>/g, " "), { displayMode, throwOnError: false });

function transform(html) {
  let found = false;
  const parts = html.split(SKIP); // note: split with a capture group interleaves tag names
  const skipped = html.match(SKIP) ?? [];
  // rebuild: text chunks are every (1 + groups) item; here SKIP has 1 group
  let out = "", k = 0;
  for (let i = 0; i < parts.length; i += 2) {
    out += parts[i].replace(MATH, (m, d, i2) => {
      found = true;
      return d !== undefined ? render(d, true) : render(i2, false);
    });
    if (k < skipped.length) out += skipped[k++];
  }
  return { out, found };
}

function* walk(dir) {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name);
    if (e.isDirectory()) yield* walk(p);
    else if (e.name.endsWith(".html")) yield p;
  }
}

let n = 0;
for (const f of walk(OUT)) {
  const html = readFileSync(f, "utf8");
  if (!html.includes("$")) continue;
  const { out, found } = transform(html);
  if (!found) continue;
  writeFileSync(f, out.replace("</head>", '<link rel="stylesheet" href="/katex/katex.min.css"></head>'));
  n++;
}
if (n) cpSync("node_modules/katex/dist/fonts", join(OUT, "katex/fonts"), { recursive: true });
if (n) cpSync("node_modules/katex/dist/katex.min.css", join(OUT, "katex/katex.min.css"));
console.log(`math: rendered ${n} page(s)`);
