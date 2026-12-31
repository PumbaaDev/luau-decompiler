import assert from 'node:assert/strict';
import { test } from 'node:test';
import { luauLanguage } from '../src/ui/codemirror_luau.ts';
import { disasmLanguage } from '../src/ui/codemirror_disasm.ts';

function tokens(language, text) {
  const found = [];
  language.parser.parse(text).iterate({
    enter: (node) => {
      if (node.from < node.to && node.name !== 'Document') found.push([text.slice(node.from, node.to), node.name]);
    },
  });
  return found;
}
const kind = (list, word) => list.find(([text]) => text === word)?.[1];

test('luau: contextual keywords, types, compound operators, literals', () => {
  const t = tokens(luauLanguage, 'export type Id = number\nlocal x: Id = 0b1010 + 0xFF\nx //= 2; x ..= "s"; x += 1\ncontinue\nlocal type = typeof(x)');
  for (const word of ['export', 'continue', 'typeof', 'local']) assert.equal(kind(t, word), 'keyword', word);
  for (const word of ['//=', '..=', '+=']) assert.equal(kind(t, word), 'operator', word);
  assert.equal(kind(t, '0b1010'), 'number');
  assert.equal(kind(t, '0xFF'), 'number');
  assert.equal(kind(t, 'number'), 'typeName');
  assert.equal(kind(t, 'type'), 'keyword');
});

test('luau: interpolation holes are code, the rest is string', () => {
  const t = tokens(luauLanguage, 'print(`a {count + {1}} b`) return');
  assert.equal(kind(t, 'count'), 'variableName');
  assert.ok(t.some(([text, name]) => name === 'string' && text.includes(' b`')), JSON.stringify(t));
  assert.equal(kind(t, 'return'), 'keyword');
});

test('luau: long comments and strings span lines', () => {
  const t = tokens(luauLanguage, '--[==[ a\n local ]==] local s = [[\nif]] end');
  assert.equal(t.filter(([, name]) => name === 'keyword').map(([w]) => w).join(' '), 'local end');
});

test('disasm: offsets, opcodes, registers, constants, targets', () => {
  const t = tokens(disasmLanguage, '; === Proto 0 "f"  ===\n    12: [0x21] ADD              R1 K2 U0 L4 ; note');
  assert.equal(kind(t, '12:'), 'meta');
  assert.equal(kind(t, 'ADD'), 'keyword');
  assert.equal(kind(t, 'R1'), 'variableName');
  assert.equal(kind(t, 'K2'), 'typeName');
  assert.equal(kind(t, 'L4'), 'labelName');
  assert.equal(kind(t, '; note'), 'comment');
});
