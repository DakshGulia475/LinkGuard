import React, { createContext, useState, useEffect, useCallback } from 'react';
import { authApi } from '../api/authApi.js';
import { getStoredToken, setStoredToken, clearStoredToken } from '../utils/tokenStorage.js';
import { registerUnauthorizedCallback } from '../api/client.js';

export const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [isLoading, setIsLoading] = useState(true);
  const [authError, setAuthError] = useState(null);

  const logout = useCallback(() => {
    clearStoredToken();
    setUser(null);
    setAuthError(null);
  }, []);

  // Register automatic 401 logout callback
  useEffect(() => {
    registerUnauthorizedCallback(() => {
      logout();
    });
  }, [logout]);

  // Verify session on application initialization
  useEffect(() => {
    let isMounted = true;

    async function initializeSession() {
      const existingToken = getStoredToken();
      if (!existingToken) {
        if (isMounted) setIsLoading(false);
        return;
      }

      try {
        const data = await authApi.getMe();
        if (isMounted && data?.user) {
          setUser(data.user);
        }
      } catch (err) {
        // If token is invalid or expired, clear it
        if (isMounted) {
          clearStoredToken();
          setUser(null);
        }
      } finally {
        if (isMounted) {
          setIsLoading(false);
        }
      }
    }

    initializeSession();

    return () => {
      isMounted = false;
    };
  }, []);

  const login = async (email, password) => {
    setAuthError(null);
    try {
      const data = await authApi.login(email, password);
      if (data?.token && data?.user) {
        setStoredToken(data.token);
        setUser(data.user);
        return data.user;
      }
      throw new Error('Authentication response did not contain user data.');
    } catch (err) {
      setAuthError(err.message);
      throw err;
    }
  };

  const register = async (email, password) => {
    setAuthError(null);
    try {
      const regData = await authApi.register(email, password);
      // Backend registration succeeds with 201 and user object.
      // Automatically attempt login for smooth workflow.
      try {
        await login(email, password);
      } catch {
        // If auto-login fails for any reason, user is still registered
      }
      return regData;
    } catch (err) {
      setAuthError(err.message);
      throw err;
    }
  };

  const value = {
    user,
    isAuthenticated: !!user,
    isLoading,
    authError,
    login,
    register,
    logout,
    clearError: () => setAuthError(null),
  };

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}
