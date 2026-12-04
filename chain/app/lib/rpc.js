// Minimal JSON-RPC 2.0 client over global fetch.
export class RpcError extends Error {
  constructor(message, code, data) {
    super(message);
    this.name = 'RpcError';
    this.code = code;
    this.data = data;
  }
}

let nextId = 1;

export async function rpc(url, method, params = []) {
  let res;
  try {
    res = await fetch(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: nextId++, method, params }),
    });
  } catch (e) {
    throw new RpcError(`Network error: ${e && e.message ? e.message : e}`);
  }
  let body;
  try {
    body = await res.json();
  } catch {
    throw new RpcError(`Invalid RPC response (HTTP ${res.status})`);
  }
  if (body && body.error) throw new RpcError(body.error.message || 'RPC error', body.error.code, body.error.data);
  if (!res.ok || !body || !('result' in body)) throw new RpcError(`Invalid RPC response (HTTP ${res.status})`);
  return body.result;
}
