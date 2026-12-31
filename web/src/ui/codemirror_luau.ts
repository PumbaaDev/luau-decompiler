// Hand-written StreamLanguage mode for Luau.
import { StreamLanguage, type StreamParser, type StringStream } from '@codemirror/language';
import { tags } from '@lezer/highlight';

const KEYWORDS = new Set(
  'and break do else elseif end for function if in local not or repeat return then until while continue'.split(' '),
);
const ATOMS = new Set(['nil', 'true', 'false', 'self']);
const BUILTINS = new Set(
  ('assert error getfenv getmetatable ipairs next pairs pcall print rawequal rawget rawlen rawset require select ' +
    'setfenv setmetatable tonumber tostring type typeof unpack xpcall math string table coroutine bit32 utf8 os ' +
    'debug buffer vector task game workspace script Instance Enum').split(' '),
);
const BASIC_TYPES = new Set('any unknown never number string boolean thread buffer vector userdata'.split(' '));

type Mode =
  | { kind: 'code' }
  | { kind: 'long'; level: number; style: 'comment' | 'string' }
  | { kind: 'quote'; quote: string }
  | { kind: 'template' }
  | { kind: 'hole'; depth: number };

interface State {
  stack: Mode[];
  /** Set after `type` / `::` so the following name is coloured as a type. */
  expectType: boolean;
}

const top = (state: State): Mode => state.stack[state.stack.length - 1] ?? { kind: 'code' };

function long(stream: StringStream, state: State, level: number, style: 'comment' | 'string'): string {
  const close = `]${'='.repeat(level)}]`;
  const at = stream.string.indexOf(close, stream.pos);
  if (at < 0) stream.skipToEnd();
  else {
    stream.pos = at + close.length;
    state.stack.pop();
  }
  return style;
}

function quoted(stream: StringStream, state: State, quote: string): string {
  while (!stream.eol()) {
    const c = stream.next();
    if (c === '\\') stream.next();
    else if (c === quote) {
      state.stack.pop();
      return 'string';
    }
  }
  // A short string only continues onto the next line after a trailing backslash or \z.
  if (!/\\z?\s*$/.test(stream.string)) state.stack.pop();
  return 'string';
}

function template(stream: StringStream, state: State): string {
  if (stream.peek() === '{') {
    stream.next();
    state.stack.push({ kind: 'hole', depth: 0 });
    return 'punctuation';
  }
  while (!stream.eol()) {
    const c = stream.peek();
    if (c === '{') return 'string';
    stream.next();
    if (c === '\\') stream.next();
    else if (c === '`') {
      state.stack.pop();
      return 'string';
    }
  }
  return 'string';
}

function code(stream: StringStream, state: State): string | null {
  if (stream.eatSpace()) return null;
  if (stream.match('--')) {
    const open = stream.match(/^\[(=*)\[/) as RegExpMatchArray | null;
    if (open) {
      state.stack.push({ kind: 'long', level: open[1]!.length, style: 'comment' });
      return long(stream, state, open[1]!.length, 'comment');
    }
    stream.skipToEnd();
    return 'comment';
  }
  const open = stream.match(/^\[(=*)\[/) as RegExpMatchArray | null;
  if (open) {
    state.stack.push({ kind: 'long', level: open[1]!.length, style: 'string' });
    return long(stream, state, open[1]!.length, 'string');
  }
  const ch = stream.peek()!;
  if (ch === '"' || ch === "'") {
    stream.next();
    state.stack.push({ kind: 'quote', quote: ch });
    return quoted(stream, state, ch);
  }
  if (ch === '`') {
    stream.next();
    state.stack.push({ kind: 'template' });
    return 'string';
  }
  if (stream.match(/^0[bB][01_]+/) || stream.match(/^0[xX][0-9a-fA-F_]+/)) return 'number';
  if (stream.match(/^(\d[\d_]*(\.[\d_]*)?|\.\d[\d_]*)([eE][+-]?[\d_]+)?/)) return 'number';
  if (stream.match(/^@[A-Za-z_]\w*/)) return 'meta';
  const word = stream.match(/^[A-Za-z_]\w*/) as RegExpMatchArray | null;
  if (word) return identifier(stream, state, word[0]);
  if (stream.match('::') || stream.match('->')) {
    state.expectType = true;
    return 'operator';
  }
  if (stream.match(/^(\/\/=|\.\.=|\.\.\.|\/\/|\.\.|==|~=|<=|>=|\+=|-=|\*=|\/=|%=|\^=)/)) return 'operator';
  stream.next();
  const hole = top(state);
  if (hole.kind === 'hole') {
    if (ch === '{') hole.depth++;
    if (ch === '}') {
      if (hole.depth === 0) state.stack.pop();
      else hole.depth--;
    }
  }
  if (ch === ':') {
    state.expectType = !/^\s*[A-Za-z_]\w*\s*[({"']/.test(stream.string.slice(stream.pos));
    return 'punctuation';
  }
  return /[+\-*/%^#<>=&|?]/.test(ch) ? 'operator' : 'punctuation';
}

function identifier(stream: StringStream, state: State, word: string): string {
  const afterDot = stream.string.charAt(stream.start - 1) === '.' && stream.string.charAt(stream.start - 2) !== '.';
  const wantType = state.expectType;
  state.expectType = false;
  if (afterDot) return 'propertyName';
  if (KEYWORDS.has(word)) return 'keyword';
  // `export` and `type` are contextual: keywords only when they start a declaration.
  if (word === 'export' && stream.match(/^\s+(type|function)\b/, false)) return 'keyword';
  if (word === 'type' && stream.match(/^\s+[A-Za-z_]/, false)) {
    state.expectType = true;
    return 'keyword';
  }
  if (word === 'typeof') return 'keyword';
  if (ATOMS.has(word)) return 'atom';
  if (wantType || (BASIC_TYPES.has(word) && !stream.match(/^\s*[.(]/, false))) return 'typeName';
  if (BUILTINS.has(word)) return 'standard';
  return 'variableName';
}

const parser: StreamParser<State> = {
  name: 'luau',
  startState: () => ({ stack: [], expectType: false }),
  copyState: (s) => ({ stack: s.stack.map((m) => ({ ...m })), expectType: s.expectType }),
  token(stream, state) {
    const mode = top(state);
    if (mode.kind === 'long') return long(stream, state, mode.level, mode.style);
    if (mode.kind === 'quote') return quoted(stream, state, mode.quote);
    if (mode.kind === 'template') return template(stream, state);
    return code(stream, state);
  },
  languageData: { commentTokens: { line: '--', block: { open: '--[[', close: ']]' } } },
  tokenTable: { standard: tags.standard(tags.variableName) },
};

export const luauLanguage = StreamLanguage.define(parser);
