import React, { useState } from 'react';
import { mfaSetup, mfaEnable, mfaDisable } from '../vaultClient.js';

export default function MfaPanel({ session, onChange }) {
  const [setup, setSetup] = useState(null);
  const [code, setCode] = useState('');
  const [error, setError] = useState('');
  const enabled = session.user.mfaEnabled;

  const wrap = (fn) => async () => { setError(''); try { await fn(); onChange(); } catch (e) { setError(e.message); } };

  return (
    <section className="card small">
      <h2>Two-factor authentication</h2>
      <p className="muted">Required for shares and links flagged “MFA”. TOTP, compatible with any authenticator app.</p>
      {error && <div className="banner err">{error}</div>}
      {!enabled && !setup && <button onClick={wrap(async () => setSetup(await mfaSetup(session)))}>Set up MFA</button>}
      {!enabled && setup && (<>
        <p>Add this secret to your authenticator app: <code>{setup.secret}</code></p>
        <p className="fine">Or open <code className="link">{setup.otpauthUrl}</code></p>
        <div className="row"><input inputMode="numeric" maxLength={6} placeholder="123456" value={code} onChange={(e) => setCode(e.target.value)} />
          <button onClick={wrap(async () => { await mfaEnable(session, code); setSetup(null); setCode(''); })}>Confirm & enable</button></div>
      </>)}
      {enabled && (<div className="row">
        <span className="pill ok">Enabled</span>
        <input inputMode="numeric" maxLength={6} placeholder="current code" value={code} onChange={(e) => setCode(e.target.value)} />
        <button className="ghost" onClick={wrap(async () => { await mfaDisable(session, code); setCode(''); })}>Disable</button>
      </div>)}
    </section>
  );
}
