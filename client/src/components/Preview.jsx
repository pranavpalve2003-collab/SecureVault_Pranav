import React, { useEffect, useMemo } from 'react';
import { previewKind } from '../util.js';

/** Renders an already-decrypted blob. Decryption happened in this browser; nothing was sent anywhere. */
export default function Preview({ meta, blob, onClose }) {
  const kind = previewKind(meta);
  const url = useMemo(() => {
    const type = kind === 'pdf' ? 'application/pdf' : meta.type;
    return URL.createObjectURL(new Blob([blob], { type }));
  }, [blob, meta, kind]);
  useEffect(() => () => URL.revokeObjectURL(url), [url]);
  useEffect(() => {
    const h = (e) => e.key === 'Escape' && onClose();
    window.addEventListener('keydown', h);
    return () => window.removeEventListener('keydown', h);
  }, [onClose]);

  return (
    <div className="modal" onClick={onClose}>
      <div className="dialog wide" onClick={(e) => e.stopPropagation()}>
        <div className="row"><h3>{meta.name}</h3><button className="ghost" onClick={onClose}>Close</button></div>
        <p className="fine">🔓 Decrypted locally in your browser.</p>
        {kind === 'pdf' && <iframe title={meta.name} src={url} className="pdf" />}
        {kind === 'image' && <img alt={meta.name} src={url} className="img" />}
      </div>
    </div>
  );
}
