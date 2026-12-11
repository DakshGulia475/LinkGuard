import apiClient from './client.js';

export const authApi = {
  /**
   * Register a new user account.
   * Backend returns: { message, user: { id, email } }
   */
  async register(email, password) {
    const response = await apiClient.post('/api/auth/register', { email, password });
    return response.data;
  },

  /**
   * Authenticate an existing user.
   * Backend returns: { message, user: { id, email }, token }
   */
  async login(email, password) {
    const response = await apiClient.post('/api/auth/login', { email, password });
    return response.data;
  },

  /**
   * Verify session and retrieve current user.
   * Backend returns: { user: { id, email } }
   */
  async getMe() {
    const response = await apiClient.get('/api/auth/me');
    return response.data;
  },
};
