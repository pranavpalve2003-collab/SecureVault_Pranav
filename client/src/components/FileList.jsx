import React, { useState } from 'react';
import { downloadFile, saveBlob, deleteFile, revokeAndRotate } from '../vaultClient.js';
import { fmtBytes, fmtDate, previewKind } from '../util.js';
import ShareDialog from './ShareDialog.jsx';
import AuditPanel from './AuditPanel.jsx';
import Preview from './Preview.jsx';

export default function FileList({ session, files, onChange }) {
  const [busy, setBusy] = useState({});
  const [share, setShare] = useState(null);
  const [audit, setAudit] = useState(null);
  const [preview, setPreview] = useState(null);
  const [error, setError] = useState('');

  const run = async (f, label, fn) => {
    setError('');
    setBusy((b) => ({ ...b, [f.id]: label }));
    try { await fn(); } catch (e) { if (e.name !== 'AbortError') setError(`${f.meta.name}: ${e.message}`); }
    finally { setBusy((b) => { const n = { ...b }; delete n[f.id]; return n; }); }
  };

  const onDownload = (f) => run(f, 'Decrypting…', async () => {
    const { meta, blob } = await downloadFile(session, f.id, { onProgress: ({ done, total }) => setBusy((b) => ({ ...b, [f.id]: `Decrypting ${done}/${total}` })) });
    if (blob) saveBlob(blob, meta.name);
  });
  const onPreview = (f) => run(f, 'Decrypting…', async () => {
    const { meta, blob } = await downloadFile(session, f.id, { saveAs: false });
    setPreview({ meta, blob });
  });
  const onRotate = (f) => run(f, 'Re-keying…', async () => {
    await revokeAndRotate(session, f.id, null, { onProgress: ({ done, total }) => setBusy((b) => ({ ...b, [f.id]: `Re-keying ${done}/${total}` })) });
    await onChange();
  });
  const onDelete = (f) => { if (confirm(`Permanently delete “${f.meta.name}” for everyone?`)) run(f, 'Deleting…', async () => { await deleteFile(session, f.id); await onChange(); }); };

  if (!files.length) return <p className="muted empty">No files yet. Your encrypted files will appear here.</p>;

  return (
    <section>
      <h2>Files</h2>
      {error && <div className="banner err">{error}</div>}
      <table className="files">
        <thead><tr><th>Name</th><th>Size</th><th>Access</th><th>Added</th><th /></tr></thead>
        <tbody>
          {files.map((f) => (
            <tr key={f.id}>
              <td>
                <span className="name">{f.meta.name}</span>
                {f.needsRotation && <span className="pill warn" title="A viewer was revoked but still holds the old key. Re-key to protect the file going forward.">re-key recommended</span>}
                {f.requireMfa && <span className="pill">MFA</span>}
              </td>
              <td>{fmtBytes(f.meta.size)}</td>
              <td>{f.role === 'owner' ? 'Owner' : <>Viewer <span className="muted">· {f.ownerEmail}</span></>}</td>
              <td>{fmtDate(f.createdAt)}</td>
              <td className="actions">
                {busy[f.id] ? <span className="muted">{busy[f.id]}</span> : (<>
                  {previewKind(f.meta) && <button onClick={() => onPreview(f)}>Preview</button>}
                  <button onClick={() => onDownload(f)}>Download</button>
                  {f.role === 'owner' && <>
                    <button onClick={() => setShare(f)}>Share</button>
                    <button onClick={() => setAudit(f)}>Audit</button>
                    <button onClick={() => confirm('Re-encrypt this file under a brand-new key? Active share links will stop working.') && onRotate(f)} className={f.needsRotation ? 'warn' : ''}>Re-key</button>
                    <button className="danger" onClick={() => onDelete(f)}>Delete</button>
                  </>}
                </>)}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {share && <ShareDialog session={session} file={share} onClose={() => { setShare(null); onChange(); }} />}
      {audit && <AuditPanel session={session} file={audit} onClose={() => setAudit(null)} />}
      {preview && <Preview {...preview} onClose={() => setPreview(null)} />}
    </section>
  );
}
