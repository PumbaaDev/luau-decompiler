import { useEffect, useRef } from 'preact/hooks';
import type { MutableRef } from 'preact/hooks';
import { defaultKeymap } from '@codemirror/commands';
import { HighlightStyle, syntaxHighlighting, type Language } from '@codemirror/language';
import { highlightSelectionMatches, openSearchPanel, search, searchKeymap } from '@codemirror/search';
import { EditorState, StateEffect, StateField } from '@codemirror/state';
import { Decoration, EditorView, drawSelection, highlightActiveLine, keymap, lineNumbers, type DecorationSet } from '@codemirror/view';
import { tags as t } from '@lezer/highlight';

export interface EditorHandle {
  highlight(from: number, to: number): void;
  reveal(line: number): void;
  openSearch(): void;
}

const setRange = StateEffect.define<{ from: number; to: number } | null>();
const lineMark = Decoration.line({ class: 'cm-block-line' });

const rangeField = StateField.define<DecorationSet>({
  create: () => Decoration.none,
  update(marks, tr) {
    let next = marks.map(tr.changes);
    for (const effect of tr.effects) {
      if (!effect.is(setRange)) continue;
      const doc = tr.state.doc;
      const range = effect.value;
      next = Decoration.none;
      if (!range || range.from < 1 || range.from > doc.lines) continue;
      const last = Math.min(Math.max(range.to, range.from), doc.lines, range.from + 2000);
      const lines = [];
      for (let n = range.from; n <= last; n++) lines.push(lineMark.range(doc.line(n).from));
      next = Decoration.set(lines);
    }
    return next;
  },
  provide: (field) => EditorView.decorations.from(field),
});

const colours = HighlightStyle.define([
  { tag: t.keyword, color: '#c792ea' },
  { tag: t.atom, color: '#f78c6c' },
  { tag: t.number, color: '#f78c6c' },
  { tag: t.string, color: '#a5d6a7' },
  { tag: t.comment, color: '#64748b', fontStyle: 'italic' },
  { tag: t.typeName, color: '#ffcb6b' },
  { tag: t.standard(t.variableName), color: '#82aaff' },
  { tag: t.propertyName, color: '#89ddff' },
  { tag: t.operator, color: '#89ddff' },
  { tag: t.labelName, color: '#f472b6' },
  { tag: t.meta, color: '#94a3b8' },
  { tag: t.heading, color: '#38bdf8', fontWeight: 'bold' },
]);

interface Props {
  text: string;
  language: Language;
  label: string;
  handle: MutableRef<EditorHandle | null>;
  onLine?: (line: number) => void;
}

export function CodeEditor({ text, language, label, handle, onLine }: Props) {
  const host = useRef<HTMLDivElement>(null);
  const view = useRef<EditorView | null>(null);
  const lineCallback = useRef(onLine);
  lineCallback.current = onLine;

  useEffect(() => {
    const editor = new EditorView({
      parent: host.current!,
      state: EditorState.create({
        extensions: [
          lineNumbers(),
          drawSelection(),
          highlightActiveLine(),
          highlightSelectionMatches(),
          search({ top: true }),
          keymap.of([...searchKeymap, ...defaultKeymap]),
          language,
          syntaxHighlighting(colours),
          rangeField,
          EditorState.readOnly.of(true),
          EditorView.contentAttributes.of({ 'aria-label': label }),
          EditorView.theme({}, { dark: true }),
          EditorView.updateListener.of((update) => {
            if (!update.transactions.some((tr) => tr.isUserEvent('select'))) return;
            lineCallback.current?.(update.state.doc.lineAt(update.state.selection.main.head).number);
          }),
        ],
      }),
    });
    view.current = editor;
    const reveal = (line: number) => {
      if (line < 1 || line > editor.state.doc.lines) return;
      editor.dispatch({ effects: EditorView.scrollIntoView(editor.state.doc.line(line).from, { y: 'center' }) });
    };
    handle.current = {
      reveal,
      highlight(from, to) {
        editor.dispatch({ effects: setRange.of({ from, to }) });
        reveal(from);
      },
      openSearch: () => void openSearchPanel(editor),
    };
    return () => {
      handle.current = null;
      editor.destroy();
    };
  }, []);

  useEffect(() => {
    const editor = view.current!;
    if (editor.state.doc.toString() === text) return;
    editor.dispatch({ changes: { from: 0, to: editor.state.doc.length, insert: text }, effects: setRange.of(null) });
  }, [text]);

  return <div class="editor" ref={host} />;
}
