import apiClient from './client.js';

export const scanApi = {
  /**
   * Submit a URL for inspection and risk assessment.
   * Backend returns full scan report object with id.
   */
  async checkUrl(url) {
    const response = await apiClient.post('/api/check-url', { url });
    return response.data;
  },

  /**
   * Retrieve paginated V2 scan history with optional filters.
   * Query params: page, limit, threatRisk, securityPosture, inspectionConfidence, policyStatus, search.
   */
  async getScans(params = {}) {
    const cleanParams = {};
    if (params.page) cleanParams.page = params.page;
    if (params.limit) cleanParams.limit = params.limit;
    if (params.threatRisk) cleanParams.threatRisk = params.threatRisk;
    if (params.securityPosture) cleanParams.securityPosture = params.securityPosture;
    if (params.inspectionConfidence) cleanParams.inspectionConfidence = params.inspectionConfidence;
    if (params.policyStatus) cleanParams.policyStatus = params.policyStatus;
    if (params.search && params.search.trim()) cleanParams.search = params.search.trim();

    const response = await apiClient.get('/api/scans', { params: cleanParams });
    return response.data;
  },

  /**
   * Retrieve a single complete scan report by its ObjectId.
   */
  async getScanById(id) {
    const response = await apiClient.get(`/api/scans/${id}`);
    return response.data;
  },

  /**
   * Delete a scan report by its ObjectId.
   */
  async deleteScan(id) {
    const response = await apiClient.delete(`/api/scans/${id}`);
    return response.data;
  },
};
