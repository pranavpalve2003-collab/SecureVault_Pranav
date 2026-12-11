import React, { useEffect, useState } from 'react';
import { get } from '../api.js';
import { openLink, downloadFromLink, saveBlob } from '../vaultClient.js';
import { fmtBytes, previewKind } from '../util.js';
import Preview from './Preview.jsx';

/** Recipient page: /s/<token>#<fragment>. No account needed unless the link demands MFA. */
export default function SharePage() {
  const token = window.location.pathname.split('/')[2];
  const fragment = window.location.hash.slice(1);
  const [info, setInfo] = useState(null);
  const [pw, setPw] = useState('');
  const [state, setState] = useState({ phase: 'loading' });
  const [auth, setAuth] = useState('');
  const [progress, setProgress] = useState(null);
  const [preview, setPreview] = useState(null);

  useEffect(() => {
    // Remove the secret from the address bar / history once read.
    if (fragment) history.replaceState(null, '', window.location.pathname);
    get(`/api/links/${token}/info`).then((i) => { setInfo(i); setState({ phase: 'ready' }); }).catch((e) => setState({ phase: 'error', msg: e.message }));
  }, []); // eslint-disable-line

  const unlock = async (e) => {
    e?.preventDefault();
    setState({ phase: 'working' });
    try {
      const r = await openLink(token, fragment, pw, auth || undefined);
      setState({ phase: 'unlocked', r });
    } catch (err) {
      setState({ phase: 'ready', msg: err.name === 'OperationError' ? 'Wrong password or corrupted link.' : err.message });
    }
  };

  const fetchBlob = async (saveAs) => {
    const { r } = state;
    setState({ phase: 'unlocked', r, busy: true });
    try {
      const blob = await downloadFromLink(token, r, { saveAs, onProgress: setProgress });
      setState({ phase: 'unlocked', r });
      return blob;
    } catch (err) { setState({ phase: 'error', msg: err.message }); }
  };

  if (!fragment && state.phase !== 'unlocked' && state.phase !== 'error') {
    return <Shell><p className="banner err">This link is incomplete: the decryption secret (the part after “#”) is missing.</p></Shell>;
  }
  return (
    <Shell>
      {state.phase === 'loading' && <p className="muted">Checking link…</p>}
      {state.phase === 'error' && <p className="banner err">{state.msg}</p>}
      {(state.phase === 'ready' || state.phase === 'working') && (
        <form onSubmit={unlock}>
          <p>Someone shared an end-to-end encrypted file with you.</p>
          {info?.hasPassword && <label>Password<input type="password" required value={pw} onChange={(e) => setPw(e.target.value)} autoFocus /></label>}
          {info?.requireMfa && <label>Session token (MFA-verified)<input value={auth} onChange={(e) => setAuth(e.target.value)} placeholder="paste your SecureVault access token" /></label>}
          {state.msg && <div className="banner err">{state.msg}</div>}
          <button disabled={state.phase === 'working'}>{state.phase === 'working' ? 'Unlocking…' : 'Unlock file'}</button>
        </form>
      )}
      {state.phase === 'unlocked' && (
        <div>
          <h2>{state.r.meta.name}</h2>
          <p className="muted">{fmtBytes(state.r.meta.size)} · decrypts in your browser</p>
          {state.busy ? <progress value={progress?.done || 0} max={progress?.total || 1} /> : (
            <div className="actions">
              <button onClick={async () => { const b = await fetchBlob(true); if (b) saveBlob(b, state.r.meta.name); }}>Download</button>
            </div>
          )}
          <p className="fine">This link has a limited number of opens; reload requires a new open.</p>
        </div>
      )}
      {preview && <Preview {...preview} onClose={() => setPreview(null)} />}
    </Shell>
  );
}

const Shell = ({ children }) => (
  <div className="auth"><div className="card"><h1>🔐 SecureVault</h1>{children}</div></div>
);
