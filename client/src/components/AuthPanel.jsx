import React, { useState } from 'react';
import { login, register } from '../vaultClient.js';

export default function AuthPanel({ onSession }) {
  const [mode, setMode] = useState('login');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [code, setCode] = useState('');
  const [mfa, setMfa] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const submit = async (e) => {
    e.preventDefault();
    setBusy(true); setError('');
    try {
      if (mfa) { onSession(await mfa.complete(code)); return; }
      if (mode === 'register') {
        if (password.length < 10) throw new Error('Use at least 10 characters — this password protects your encryption keys and cannot be reset.');
        await register(email, password);
      }
      const r = await login(email, password);
      if (r.mfa) setMfa(r.mfa); else onSession(r.session);
    } catch (err) { setError(err.message); } finally { setBusy(false); }
  };

  return (
    <div className="auth">
      <form className="card" onSubmit={submit}>
        <h1>🔐 SecureVault</h1>
        <p className="muted">{mfa ? 'Enter the 6-digit code from your authenticator app.' : mode === 'login' ? 'Unlock your vault.' : 'Create your vault.'}</p>
        {!mfa && (<>
          <label>Email<input type="email" required value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="username" /></label>
          <label>Password<input type="password" required value={password} onChange={(e) => setPassword(e.target.value)} autoComplete={mode === 'login' ? 'current-password' : 'new-password'} /></label>
        </>)}
        {mfa && <label>Authentication code<input inputMode="numeric" pattern="\d{6}" maxLength={6} required value={code} onChange={(e) => setCode(e.target.value)} autoFocus /></label>}
        {error && <div className="banner err">{error}</div>}
        <button disabled={busy}>{busy ? 'Deriving keys…' : mfa ? 'Verify' : mode === 'login' ? 'Unlock' : 'Create account'}</button>
        {!mfa && <button type="button" className="link" onClick={() => setMode(mode === 'login' ? 'register' : 'login')}>
          {mode === 'login' ? 'Need an account? Register' : 'Have an account? Sign in'}
        </button>}
        {mode === 'register' && !mfa && <p className="fine">Your password never leaves this browser. It derives the key that protects your private key, so if you forget it your files cannot be recovered — by anyone.</p>}
      </form>
    </div>
  );
}
