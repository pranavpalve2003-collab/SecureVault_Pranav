import React, { useCallback, useEffect, useState } from 'react';
import AuthPanel from './components/AuthPanel.jsx';
import Uploader from './components/Uploader.jsx';
import FileList from './components/FileList.jsx';
import MfaPanel from './components/MfaPanel.jsx';
import { listFiles } from './vaultClient.js';

export default function App() {
  const [session, setSession] = useState(null);
  const [files, setFiles] = useState([]);
  const [error, setError] = useState('');
  const [, force] = useState(0);

  const refresh = useCallback(async () => {
    if (!session) return;
    try { setFiles(await listFiles(session)); setError(''); } catch (e) { setError(e.message); }
  }, [session]);

  useEffect(() => { refresh(); }, [refresh]);

  if (!session) return <AuthPanel onSession={setSession} />;

  return (
    <div className="shell">
      <header className="top">
        <div>
          <h1>🔐 SecureVault</h1>
          <p className="muted">Zero-knowledge storage — files are encrypted in your browser; the server only ever sees ciphertext.</p>
        </div>
        <div className="who">
          <span>{session.user.email}</span>
          <span className={`pill ${session.mfa ? 'ok' : 'warn'}`}>{session.mfa ? 'MFA session' : 'no MFA'}</span>
          <button className="ghost" onClick={() => { setSession(null); setFiles([]); }}>Lock</button>
        </div>
      </header>
      {error && <div className="banner err">{error}</div>}
      <Uploader session={session} onDone={refresh} />
      <FileList session={session} files={files} onChange={refresh} />
      <MfaPanel session={session} onChange={() => force((n) => n + 1)} />
    </div>
  );
}
