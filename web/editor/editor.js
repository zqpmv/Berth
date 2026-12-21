// Berth code editor: CodeMirror 6 on textareas marked data-editor="caddyfile|json".
// Built into web/static/vendor/berth-editor.js (see docs/development.md).
import {EditorState} from "@codemirror/state";
import {EditorView, keymap, lineNumbers, highlightActiveLine, highlightActiveLineGutter, drawSelection, placeholder} from "@codemirror/view";
import {defaultKeymap, history, historyKeymap, indentWithTab} from "@codemirror/commands";
import {StreamLanguage, syntaxHighlighting, HighlightStyle, bracketMatching, indentOnInput, indentUnit} from "@codemirror/language";
import {autocompletion, completionKeymap, closeBrackets, closeBracketsKeymap} from "@codemirror/autocomplete";
import {searchKeymap, highlightSelectionMatches} from "@codemirror/search";
import {json} from "@codemirror/lang-json";
import {tags} from "@lezer/highlight";

// Standard Caddyfile directives (caddyserver.com/docs/caddyfile/directives).
const DIRECTIVES = ["abort","acme_server","basic_auth","bind","encode","error","file_server","forward_auth","fs","handle",
  "handle_errors","handle_path","header","import","intercept","invoke","log","log_append","log_level","log_name","log_skip",
  "map","method","metrics","php_fastcgi","push","redir","request_body","request_header","respond","reverse_proxy","rewrite",
  "root","route","templates","timeouts","tls","tracing","try_files","uri","vars"];
// Request matchers (caddyserver.com/docs/caddyfile/matchers).
const MATCHERS = ["client_ip","expression","file","header","header_regexp","host","method","not","path","path_regexp",
  "protocol","query","remote_ip","vars","vars_regexp"];
const DSET = new Set(DIRECTIVES);

const caddyfile = StreamLanguage.define({
  name: "caddyfile",
  startState: () => ({lineStart: true}),
  token(stream, state) {
    if (stream.sol()) state.lineStart = true;
    if (stream.eatSpace()) return null;
    const first = state.lineStart;
    state.lineStart = false;
    const ch = stream.peek();
    if (ch === "#") { stream.skipToEnd(); return "comment"; }
    if (ch === '"') {
      stream.next();
      let esc = false, c;
      while ((c = stream.next()) != null) { if (c === '"' && !esc) break; esc = !esc && c === "\\"; }
      return "string";
    }
    if (ch === "`") { stream.next(); stream.skipTo("`") ? stream.next() : stream.skipToEnd(); return "string"; }
    if (ch === "{" || ch === "}") {
      stream.next();
      if (ch === "{" && /[\w.]/.test(stream.peek() || "")) { stream.match(/^[^}\s]*\}?/); return "variableName"; }
      return "brace";
    }
    if (ch === "@") { stream.match(/^@[\w-]+/); return "labelName"; }
    if (ch === "(" && first) { stream.match(/^\([\w-]+\)/); return "definition"; }
    const w = stream.match(/^[^\s{}"#]+/);
    if (!w) { stream.next(); return null; }
    const word = w[0];
    if (first && DSET.has(word)) return "keyword";
    if (first) return "propertyName";
    if (/^\d+(\.\d+)?(ms|s|m|h|d)?$/.test(word)) return "number";
    if (word.startsWith("/") || word.startsWith("*")) return "string.special";
    return null;
  },
  languageData: {commentTokens: {line: "#"}, closeBrackets: {brackets: ["{", '"', "`"]}},
});

function caddyComplete(ctx) {
  const line = ctx.state.doc.lineAt(ctx.pos);
  const before = line.text.slice(0, ctx.pos - line.from);
  const m = /^(\s*)(@?[\w-]*)$/.exec(before);
  if (!m) return null;
  const word = m[2];
  if (!ctx.explicit && word.length < 2) return null;
  const opts = DIRECTIVES.map(d => ({label: d, type: "keyword", info: "caddyserver.com/docs/caddyfile/directives/" + d}))
    .concat(MATCHERS.map(d => ({label: d, type: "property", detail: "matcher"})));
  return {from: ctx.pos - word.length, options: opts, validFor: /^[\w-]*$/};
}

const highlight = HighlightStyle.define([
  {tag: tags.comment, color: "var(--muted)", fontStyle: "italic"},
  {tag: tags.keyword, color: "var(--accent)", fontWeight: "600"},
  {tag: tags.propertyName, color: "var(--violet, #7c3aed)"},
  {tag: [tags.string, tags.special(tags.string)], color: "var(--ok, #15803d)"},
  {tag: tags.variableName, color: "var(--info, #0369a1)"},
  {tag: tags.labelName, color: "var(--warn, #b45309)"},
  {tag: tags.definition(tags.variableName), color: "var(--warn, #b45309)"},
  {tag: tags.number, color: "var(--info, #0369a1)"},
  {tag: [tags.bool, tags.null], color: "var(--accent)"},
  {tag: tags.brace, color: "var(--muted)"},
]);

const theme = EditorView.theme({
  "&": {fontSize: "13px", border: "1px solid var(--border)", borderRadius: "10px", background: "var(--surface)", color: "var(--text)"},
  "&.cm-focused": {outline: "2px solid color-mix(in srgb, var(--accent) 40%, transparent)", outlineOffset: "1px"},
  ".cm-scroller": {fontFamily: "var(--mono)", lineHeight: "1.55", minHeight: "var(--cm-min, 220px)", maxHeight: "70vh"},
  ".cm-content": {caretColor: "var(--text)"},
  ".cm-gutters": {background: "var(--surface-2)", color: "var(--muted)", border: "none", borderRadius: "10px 0 0 10px"},
  ".cm-activeLine": {background: "color-mix(in srgb, var(--accent) 6%, transparent)"},
  ".cm-activeLineGutter": {background: "transparent", color: "var(--text)"},
  ".cm-selectionBackground, &.cm-focused .cm-selectionBackground": {background: "color-mix(in srgb, var(--accent) 22%, transparent) !important"},
  ".cm-tooltip": {background: "var(--surface)", border: "1px solid var(--border)", borderRadius: "8px"},
  ".cm-tooltip-autocomplete ul li[aria-selected]": {background: "var(--accent)", color: "#fff"},
  ".cm-placeholder": {color: "var(--muted)"},
});

// CSP: the page allows the editor's stylesheet by nonce only.
const nonceMeta = document.querySelector('meta[name="csp-nonce"]');
const cspNonce = nonceMeta ? EditorView.cspNonce.of(nonceMeta.content) : [];

function attach(ta) {
  if (ta.dataset.cm) return;
  ta.dataset.cm = "1";
  const lang = ta.dataset.editor === "json" ? [json()] : [caddyfile, autocompletion({override: [caddyComplete], icons: false})];
  const rows = parseInt(ta.getAttribute("rows") || "10", 10);
  const wrap = document.createElement("div");
  wrap.className = "cm-wrap";
  wrap.style.setProperty("--cm-min", Math.max(rows, 4) * 20 + "px");
  ta.after(wrap);
  const view = new EditorView({
    parent: wrap,
    state: EditorState.create({
      doc: ta.value,
      extensions: [
        lineNumbers(), highlightActiveLineGutter(), highlightActiveLine(), history(), drawSelection(),
        indentOnInput(), bracketMatching(), closeBrackets(), highlightSelectionMatches(),
        indentUnit.of("\t"), EditorState.tabSize.of(4),
        cspNonce, syntaxHighlighting(highlight), theme, ...lang,
        placeholder(ta.getAttribute("placeholder") || ""),
        keymap.of([indentWithTab, ...closeBracketsKeymap, ...defaultKeymap, ...historyKeymap, ...searchKeymap, ...completionKeymap]),
        EditorView.contentAttributes.of({"aria-label": ta.getAttribute("aria-label") || ta.name, spellcheck: "false"}),
        EditorView.updateListener.of(u => { if (u.docChanged) { ta.value = u.state.doc.toString(); ta.dispatchEvent(new Event("input", {bubbles: true})); } }),
      ],
    }),
  });
  ta.hidden = true;
  ta.removeAttribute("required"); // the browser cannot focus a hidden field to report it
  // Keep the editor in step if something else (HTMX swap, reset) changes the textarea.
  ta.form && ta.form.addEventListener("reset", () => setTimeout(() => view.dispatch({changes: {from: 0, to: view.state.doc.length, insert: ta.value}})));
  const label = ta.closest("label");
  if (label) label.addEventListener("click", e => { if (e.target === label) view.focus(); });
}

function scan(root) { (root || document).querySelectorAll("textarea[data-editor]").forEach(attach); }
document.addEventListener("DOMContentLoaded", () => scan());
document.addEventListener("htmx:afterSettle", e => scan(e.target));
window.BerthEditor = {scan};
