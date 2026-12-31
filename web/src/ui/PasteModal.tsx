import { useState } from 'preact/hooks';
import { decodePasted, MAX_PASTE_CHARS, type PasteMode } from './decode';

interface Props {
  onBytes: (bytes: Uint8Array) => void;
  onClose: () => void;
}

export function PasteModal({ onBytes, onClose }: Props) {
  const [text, setText] = useState('');
  const [mode, setMode] = useState<PasteMode>('auto');
  const [error, setError] = useState('');

  const submit = () => {
    try {
      onBytes(decodePasted(text, mode));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  };

  return (
    <div class="overlay" onClick={(e) => e.target === e.currentTarget && onClose()}>
      <div class="modal" role="dialog" aria-modal="true" aria-label="Paste bytecode">
        <h2>Paste bytecode</h2>
        <textarea
          autoFocus
          // One over the limit, so a truncated paste is reported instead of decoded.
          maxLength={MAX_PASTE_CHARS + 1}
          spellcheck={false}
          value={text}
          placeholder="hex (0x06 0x03 ...) or base64"
          onInput={(e) => setText((e.currentTarget as HTMLTextAreaElement).value)}
        />
        {error ? <p class="error">{error}</p> : null}
        <div class="row">
          <select value={mode} onChange={(e) => setMode((e.currentTarget as HTMLSelectElement).value as PasteMode)}>
            <option value="auto">auto detect</option>
            <option value="hex">hex</option>
            <option value="base64">base64</option>
          </select>
          <span class="spacer" />
          <button onClick={onClose}>Cancel</button>
          <button class="primary" onClick={submit}>Decompile</button>
        </div>
      </div>
    </div>
  );
}
