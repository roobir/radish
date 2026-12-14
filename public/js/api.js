// Fetch wrapper for the Radish API: JSON in/out, the CSRF header on writes, and one place that
// turns HTTP errors into readable messages for toasts.
let csrf = null;

export const setCsrf = (token) => { csrf = token; };

export async function api(path, { method = 'GET', body } = {}) {
  const headers = { accept: 'application/json' };
  if (body !== undefined) headers['content-type'] = 'application/json';
  if (method !== 'GET' && csrf) headers['x-csrf-token'] = csrf;
  const response = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), credentials: 'same-origin' });
  const text = await response.text();
  let data = {};
  try { data = text ? JSON.parse(text) : {}; } catch { data = { error: text }; }
  if (!response.ok) {
    const error = new Error(data.error ?? `${response.status} ${response.statusText}`);
    error.status = response.status;
    error.data = data;
    if (response.status === 401 && path !== '/api/login' && path !== '/api/setup') window.dispatchEvent(new Event('radish:signed-out'));
    throw error;
  }
  return data;
}

export const get = (path) => api(path);
export const post = (path, body = {}) => api(path, { method: 'POST', body });
export const put = (path, body = {}) => api(path, { method: 'PUT', body });
export const del = (path) => api(path, { method: 'DELETE', body: {} });
