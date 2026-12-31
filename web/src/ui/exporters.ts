export function downloadText(filename: string, text: string, mime: string): void {
  const url = URL.createObjectURL(new Blob([text], { type: mime }));
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.append(link);
  link.click();
  link.remove();
  // Revoke after the browser has started the download.
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export const copyText = (text: string): Promise<void> => navigator.clipboard.writeText(text);

export const safeBaseName = (name: string) => name.replace(/\.(luac|bin)$/i, '').replace(/[^\w.-]+/g, '_') || 'script';
