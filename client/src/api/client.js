import axios from 'axios';
import { getStoredToken, clearStoredToken } from '../utils/tokenStorage.js';

const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || 'http://localhost:5000';

const apiClient = axios.create({
  baseURL: API_BASE_URL,
  headers: {
    'Content-Type': 'application/json',
  },
  timeout: 15000,
});

// Event listener for unauthorized session events to notify AuthContext cleanly
let onUnauthorizedCallback = null;

export function registerUnauthorizedCallback(callback) {
  onUnauthorizedCallback = callback;
}

// Attach Bearer token on outgoing requests
apiClient.interceptors.request.use(
  (config) => {
    const token = getStoredToken();
    if (token) {
      config.headers.Authorization = `Bearer ${token}`;
    }
    return config;
  },
  (error) => Promise.reject(error)
);

// Response interceptor for consistent error extraction and 401 handling
apiClient.interceptors.response.use(
  (response) => response,
  (error) => {
    const status = error.response ? error.response.status : null;
    const message =
      error.response?.data?.message ||
      (error.message === 'Network Error'
        ? 'Unable to connect to the LinkGuard backend server. Please verify the service is running.'
        : error.message || 'An unexpected error occurred');

    if (status === 401) {
      // Clear token if server rejects authentication
      // Skip if this is a login attempt (invalid credentials)
      const isLoginRequest = error.config?.url?.includes('/api/auth/login');
      if (!isLoginRequest) {
        clearStoredToken();
        if (typeof onUnauthorizedCallback === 'function') {
          onUnauthorizedCallback();
        }
      }
    }

    const err = new Error(message);
    err.status = status;
    err.data = error.response?.data || null;
    return Promise.reject(err);
  }
);

export default apiClient;
