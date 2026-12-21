# Third-party code in this folder

| File | Project | License |
|---|---|---|
| htmx.min.js, htmx-sse.min.js | htmx (https://htmx.org) | 0BSD |
| alpine-csp.min.js | Alpine.js CSP build (https://alpinejs.dev) | MIT |
| Sortable.min.js | SortableJS (https://sortablejs.github.io/Sortable/) | MIT |
| berth-editor.js | CodeMirror 6 (https://codemirror.net): @codemirror/state, view, commands, language, autocomplete, search, lang-json, @lezer/*; bundled with Berth's editor glue from web/editor/editor.js | MIT |

CodeMirror is Copyright (C) 2018-2021 by Marijn Haverbeke <marijn@haverbeke.berlin> and others, MIT License.
Rebuild berth-editor.js: `cd web/editor && npm ci && npm run build`.
