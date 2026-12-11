import React, { useCallback, useEffect, useState } from 'react';
import * as C from '../vaultClient.js';
import { fmtDate } from '../util.js';

export default function ShareDialog({ session, file, onClose }) {
  const [acl, setAcl] = useState(null);
  const [links, setLinks] = useState([]);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState('');
  // user share
  const [email, setEmail] = useState('');
  const [found, setFound] = useState(null);
  const [uMfa, setUMfa] = useState(false);
  const [uExp, setUExp] = useState('');
  // link share
  const [pw, setPw] = useState('');
  const [days, setDays] = useState(7);
  const [maxDl, setMaxDl] = useState('');
  const [lMfa, setLMfa] = useState(false);
  const [newLink, setNewLink] = useState('');

  const load = useCallback(async () => {
    try { setAcl(await C.getAcl(session, file.id)); setLinks((await C.getLinks(session, file.id)).links); } catch (e) { setError(e.message); }
  }, [session, file.id]);
  useEffect(() => { load(); }, [load]);

  const guard = (label, fn) => async () => {
    setBusy(label); setError('');
    try { await fn(); await load(); } catch (e) { setError(e.message); } finally { setBusy(''); }
  };

  const lookup = guard('lookup', async () => { setFound(await C.lookupUser(session, email.trim())); });
  const grant = guard('grant', async () => {
    await C.shareWithUser(session, file.id, found, { requireMfa: uMfa, expiresAt: uExp ? new Date(uExp).toISOString() : undefined });
    setFound(null); setEmail('');
  });
  const revoke = (entry, rotate) => guard('revoke', async () => {
    if (rotate) await C.revokeAndRotate(session, file.id, entry.userId); else await C.revokeUser(session, file.id, entry.userId);
  })();
  const makeLink = guard('link', async () => {
    const expiresAt = new Date(Date.now() + days * 86400_000).toISOString();
    setNewLink(await C.createLink(session, file.id, { password: pw || null, expiresAt, maxDownloads: maxDl ? Number(maxDl) : undefined, requireMfa: lMfa }));
    setPw('');
  });

  const viewers = acl?.entries.filter((e) => e.role === 'viewer') || [];

  return (
    <div className="modal" onClick={onClose}>
      <div className="dialog" onClick={(e) => e.stopPropagation()}>
        <div className="row"><h3>Share “{file.meta.name}”</h3><button className="ghost" onClick={onClose}>Close</button></div>
        {error && <div className="banner err">{error}</div>}

        <h4>People with access</h4>
        {acl?.needsRotation && <div className="banner warn">A viewer was revoked but may still hold the old key. Re-key the file to lock them out of future ciphertext.</div>}
        <ul className="plain">
          {acl?.entries.map((e) => (
            <li key={e.userId} className="row">
              <span>{e.email} <span className="pill">{e.role}</span>{e.requireMfa && <span className="pill">MFA</span>}{e.expiresAt && <span className="muted"> expires {fmtDate(e.expiresAt)}</span>}</span>
              {e.role === 'viewer' && <span className="actions">
                <button disabled={!!busy} onClick={() => revoke(e, true)} title="Remove access, then re-encrypt under a new key">Revoke + re-key</button>
                <button disabled={!!busy} className="ghost" onClick={() => revoke(e, false)} title="Remove access immediately; re-key later">Revoke only</button>
              </span>}
            </li>
          ))}
          {!viewers.length && <li className="muted">Only you.</li>}
        </ul>

        <h4>Share with a user</h4>
        <p className="fine">Their public key encrypts the file key; only their password-unlocked private key can open it.</p>
        <div className="row"><input placeholder="recipient@example.com" value={email} onChange={(e) => { setEmail(e.target.value); setFound(null); }} /><button disabled={!email || !!busy} onClick={lookup}>Find</button></div>
        {found && (<div className="found">
          <div>Key fingerprint for <b>{found.email}</b>: <code>{found.fingerprint}</code></div>
          <p className="fine">Confirm this fingerprint with them out-of-band to rule out a malicious server substituting a key.</p>
          <label className="check"><input type="checkbox" checked={uMfa} onChange={(e) => setUMfa(e.target.checked)} /> Require MFA session</label>
          <label>Access expires (optional)<input type="datetime-local" value={uExp} onChange={(e) => setUExp(e.target.value)} /></label>
          <button disabled={!!busy} onClick={grant}>Grant viewer access</button>
        </div>)}

        <h4>Password-protected link</h4>
        <div className="grid">
          <label>Password (optional)<input type="password" value={pw} onChange={(e) => setPw(e.target.value)} autoComplete="new-password" /></label>
          <label>Expires in (days)<input type="number" min="1" max="90" value={days} onChange={(e) => setDays(Number(e.target.value))} /></label>
          <label>Max downloads<input type="number" min="1" placeholder="unlimited" value={maxDl} onChange={(e) => setMaxDl(e.target.value)} /></label>
        </div>
        <label className="check"><input type="checkbox" checked={lMfa} onChange={(e) => setLMfa(e.target.checked)} /> Recipient must sign in with MFA</label>
        <button disabled={!!busy} onClick={makeLink}>Create link</button>
        {newLink && (<div className="found">
          <code className="link">{newLink}</code>
          <button onClick={() => navigator.clipboard.writeText(newLink)}>Copy</button>
          <p className="fine">The part after <code>#</code> is the decryption secret and never reaches our servers. {pw ? 'Share the password through a different channel.' : 'Anyone with this full link can decrypt the file.'}</p>
        </div>)}
        <ul className="plain">
          {links.map((l) => (
            <li key={l.id} className="row">
              <span>{l.revokedAt ? <s>link</s> : 'link'} · {l.downloads}{l.maxDownloads ? `/${l.maxDownloads}` : ''} downloads · expires {fmtDate(l.expiresAt)} {l.hasPassword && <span className="pill">password</span>}{l.requireMfa && <span className="pill">MFA</span>}{l.revokedAt && <span className="pill warn">revoked</span>}</span>
              {!l.revokedAt && <button className="ghost" onClick={guard('rl', () => C.revokeLink(session, file.id, l.id))}>Revoke</button>}
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}
