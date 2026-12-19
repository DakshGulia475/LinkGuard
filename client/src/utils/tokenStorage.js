const TOKEN_STORAGE_KEY = 'linkguard_auth_token';

/**
 * Checks whether a JWT token is structurally expired based on its `exp` claim.
 * Does not verify signature; server remains authoritative.
 */
export function isTokenExpired(token) {
  if (!token || typeof token !== 'string') return true;
  const parts = token.split('.');
  if (parts.length !== 3) return true;
  try {
    const base64 = parts[1].replace(/-/g, '+').replace(/_/g, '/');
    const json = atob(base64);
    const payload = JSON.parse(json);
    if (typeof payload.exp === 'number') {
      return Date.now() >= payload.exp * 1000;
    }
    return false;
  } catch {
    return true;
  }
}

/**
 * Retrieves the stored JWT token if present and not expired.
 * Clears expired tokens automatically and never logs the token string.
 */
export function getStoredToken() {
  try {
    const token = localStorage.getItem(TOKEN_STORAGE_KEY) || null;
    if (!token) return null;
    if (isTokenExpired(token)) {
      localStorage.removeItem(TOKEN_STORAGE_KEY);
      return null;
    }
    return token;
  } catch {
    return null;
  }
}

/**
 * Stores the JWT token.
 */
export function setStoredToken(token) {
  try {
    if (token) {
      localStorage.setItem(TOKEN_STORAGE_KEY, token);
    } else {
      localStorage.removeItem(TOKEN_STORAGE_KEY);
    }
  } catch {
    // Gracefully handle storage failures
  }
}

/**
 * Removes the JWT token on logout or session invalidation.
 */
export function clearStoredToken() {
  try {
    localStorage.removeItem(TOKEN_STORAGE_KEY);
  } catch {
    // Ignore
  }
}
