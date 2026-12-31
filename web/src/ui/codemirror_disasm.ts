// StreamLanguage mode for the disassembly listing.
import { StreamLanguage, type StreamParser } from '@codemirror/language';

const parser: StreamParser<null> = {
  name: 'luau-disasm',
  startState: () => null,
  token(stream) {
    // Section headers: "; === Proto 0 "name" ==="
    if (stream.sol() && stream.match(/^;\s*===.*$/)) return 'heading';
    if (stream.eatSpace()) return null;
    // Trailing or full-line comments.
    if (stream.peek() === ';') {
      stream.skipToEnd();
      return 'comment';
    }
    // PC offset at the start of an instruction line: "  12:"
    if (/^\s*$/.test(stream.string.slice(0, stream.pos)) && stream.match(/^\d+:/)) return 'meta';
    // Raw opcode byte: "[0x09]"
    if (stream.match(/^\[0x[0-9a-fA-F]+\]/)) return 'comment';
    if (stream.match(/^"(\\.|[^"\\])*"?/)) return 'string';
    // Jump targets
    if (stream.match(/^L\d+\b/)) return 'labelName';
    // Registers
    if (stream.match(/^R\d+\b/)) return 'variableName';
    // Constants, upvalues, child protos
    if (stream.match(/^[KUP]\d+\b/)) return 'typeName';
    // Opcode mnemonics
    if (stream.match(/^[A-Z][A-Z0-9_]{1,}\b/)) return 'keyword';
    if (stream.match(/^-?0x[0-9a-fA-F]+/) || stream.match(/^-?\d+(\.\d+)?/)) return 'number';
    if (stream.match(/^[a-z_]\w*(?==)/)) return 'propertyName';
    if (stream.match(/^[A-Za-z_]\w*/)) return null;
    stream.next();
    return 'punctuation';
  },
};

export const disasmLanguage = StreamLanguage.define(parser);
