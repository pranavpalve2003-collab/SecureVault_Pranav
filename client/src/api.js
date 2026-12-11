const BASE = import.meta.env?.VITE_API_URL || '';

export class ApiError extends Error {
  constructor(status, message, data) {
    super(message);
    this.status = status;
    this.data = data;
  }
}

async function parse(res) {
  const ct = res.headers.get('content-type') || '';
  if (ct.includes('application/json')) return res.json();
  if (ct.includes('octet-stream')) return new Uint8Array(await res.arrayBuffer());
  return res.status === 204 ? null : res.text();
}

export async function request(method, path, { token, body, raw, headers = {}, signal } = {}) {
  const h = { ...headers };
  if (token) h.authorization = `Bearer ${token}`;
  let payload = raw;
  if (body !== undefined) {
    h['content-type'] = 'application/json';
    payload = JSON.stringify(body);
  }
  const res = await fetch(BASE + path, { method, headers: h, body: payload, signal });
  const data = await parse(res);
  if (!res.ok) {
    const msg = (data && data.error) || `Request failed (${res.status})`;
    throw Object.assign(new ApiError(res.status, msg, data), { fatal: [400, 401, 403, 404].includes(res.status) });
  }
  return data;
}

export const get = (p, o) => request('GET', p, o);
export const post = (p, body, o) => request('POST', p, { ...o, body });
export const del = (p, o) => request('DELETE', p, o);
