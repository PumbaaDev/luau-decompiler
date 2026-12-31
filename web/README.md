# Luau playground (web)

Offline browser front end for the decompiler: Vite 6, TypeScript, Preact.
Everything runs locally; the page makes no third-party requests.

## Commands

```sh
npm install
npm run dev       # dev server
npm run build     # output in dist/
npm run preview   # serve dist/
npm run tsc       # type check
npm test          # marshalling, watchdog, paste, tree and tokenizer tests
npm run samples   # rebuild public/samples from samples_src
npm run mock      # serve dist/ with a stand-in wasm (canned output)
```

## The wasm module

Copy the `crates/luau-wasm` build output to `public/assets/luau_wasm.wasm`.
It is fetched at run time, so building the web app does not need it.

## Layout

- `src/wasm/`: ABI types, loader, watchdog, decompile and layout workers
- `src/ui/`: Preact components and CodeMirror modes
- `src/cfg/`: SVG graph rendering and pan/zoom

## Deploy note

Per the CSP spec, the `<meta>` in `index.html` does not govern worker scripts
(not tested here). Send the same policy as a response header too.

Samples 01-05 are bytecode v6 from `tools/luau/luau-compile.exe`; 06 is that
output rewritten to the v3 container by `scripts/build_samples.mjs`.
