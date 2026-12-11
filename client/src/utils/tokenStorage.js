const TOKEN_STORAGE_KEY = 'linkguard_auth_token';

/**
 * Retrieves the stored JWT token.
 * Does not log or expose the token string.
 */
export function getStoredToken() {
  try {
    return localStorage.getItem(TOKEN_STORAGE_KEY) || null;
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
