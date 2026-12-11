import React, { useRef, useState } from 'react';
import { uploadFile } from '../vaultClient.js';
import { fmtBytes } from '../util.js';

export default function Uploader({ session, onDone }) {
  const input = useRef();
  const [over, setOver] = useState(false);
  const [jobs, setJobs] = useState([]);

  const patch = (id, p) => setJobs((js) => js.map((j) => (j.id === id ? { ...j, ...p } : j)));

  const start = async (fileList) => {
    for (const file of Array.from(fileList)) {
      const id = crypto.randomUUID();
      const t0 = performance.now();
      setJobs((js) => [{ id, name: file.name, size: file.size, pct: 0, state: 'encrypting & uploading' }, ...js]);
      try {
        await uploadFile(session, file, {
          onProgress: ({ done, total, bytes }) => patch(id, { pct: Math.round((done / total) * 100), speed: bytes / ((performance.now() - t0) / 1000) }),
        });
        patch(id, { pct: 100, state: 'done', secs: (performance.now() - t0) / 1000 });
        onDone();
      } catch (e) {
        patch(id, { state: `failed: ${e.message}`, failed: true });
      }
    }
  };

  return (
    <section>
      <div
        className={`drop ${over ? 'over' : ''}`}
        onDragOver={(e) => { e.preventDefault(); setOver(true); }}
        onDragLeave={() => setOver(false)}
        onDrop={(e) => { e.preventDefault(); setOver(false); start(e.dataTransfer.files); }}
        onClick={() => input.current.click()}
        role="button" tabIndex={0}
        onKeyDown={(e) => (e.key === 'Enter' || e.key === ' ') && input.current.click()}
      >
        <input ref={input} type="file" multiple hidden onChange={(e) => { start(e.target.files); e.target.value = ''; }} />
        <strong>Drop files here or click to choose</strong>
        <span className="muted">Encrypted with AES-256-GCM in 8 MiB chunks before leaving your browser. Up to 2 GiB.</span>
      </div>
      {jobs.length > 0 && (
        <ul className="jobs">
          {jobs.map((j) => (
            <li key={j.id}>
              <div className="row"><span className="name">{j.name}</span><span className="muted">{fmtBytes(j.size)} · {j.state}{j.secs ? ` in ${j.secs.toFixed(1)}s` : j.speed ? ` · ${fmtBytes(j.speed)}/s` : ''}</span></div>
              <progress className={j.failed ? 'bad' : ''} value={j.pct} max="100" />
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
