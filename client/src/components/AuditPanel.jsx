import React, { useCallback, useEffect, useState } from 'react';
import { getAudit } from '../vaultClient.js';
import { fmtDate } from '../util.js';

const label = {
  'file.create': 'Uploaded', 'file.open': 'Opened', 'file.download.start': 'Download started', 'file.download.end': 'Download finished',
  'access.denied': 'ACCESS DENIED', 'acl.grant': 'Access granted', 'acl.revoke': 'Access revoked', 'link.create': 'Link created',
  'link.open': 'Link opened', 'link.revoke': 'Link revoked', 'link.denied': 'Link refused', 'file.rotate': 'Key rotated',
  'file.delete': 'Deleted', 'audit.view': 'Audit viewed',
};

export default function AuditPanel({ session, file, onClose }) {
  const [data, setData] = useState(null);
  const [error, setError] = useState('');
  const load = useCallback(async (verify) => {
    try { setData(await getAudit(session, file.id, verify)); setError(''); } catch (e) { setError(e.message); }
  }, [session, file.id]);
  useEffect(() => { load(true); }, [load]);

  return (
    <div className="modal" onClick={onClose}>
      <div className="dialog wide" onClick={(e) => e.stopPropagation()}>
        <div className="row"><h3>Audit trail — {file.meta.name}</h3><span><button onClick={() => load(true)}>Re-verify</button> <button className="ghost" onClick={onClose}>Close</button></span></div>
        {error && <div className="banner err">{error}</div>}
        {data?.chain && (
          <div className={`banner ${data.chain.ok ? 'ok' : 'err'}`}>
            {data.chain.ok ? `✔ Hash chain intact (${data.chain.count} events). No record has been altered, removed or reordered.`
              : `✖ Chain broken at event #${data.chain.brokenAt}: ${data.chain.reason}`}
          </div>
        )}
        <table className="files">
          <thead><tr><th>#</th><th>Time</th><th>Event</th><th>Actor</th><th>IP</th><th>Detail</th></tr></thead>
          <tbody>
            {data?.events.map((e) => (
              <tr key={e.seq} className={e.action.includes('denied') ? 'bad' : ''}>
                <td>{e.seq}</td><td>{fmtDate(e.ts)}</td><td>{label[e.action] || e.action}</td>
                <td>{e.actorEmail || (e.actorType === 'link' ? 'share link' : e.actorId || '—')}</td>
                <td>{e.ip || '—'}</td>
                <td className="muted detail">{e.detail ? JSON.stringify(e.detail) : ''}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
