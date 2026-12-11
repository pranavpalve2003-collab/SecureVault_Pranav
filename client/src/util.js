export function fmtBytes(n = 0) {
  const u = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return `${n.toFixed(n >= 10 || i === 0 ? 0 : 1)} ${u[i]}`;
}

export const fmtDate = (d) => (d ? new Date(d).toLocaleString() : '—');

export function previewKind(meta) {
  const t = meta?.type || '';
  const n = (meta?.name || '').toLowerCase();
  if (t === 'application/pdf' || n.endsWith('.pdf')) return 'pdf';
  if (t.startsWith('image/') && t !== 'image/svg+xml') return 'image'; // SVG can carry script; never preview it
  return null;
}
