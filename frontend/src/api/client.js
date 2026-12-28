/**
 * CloudSentinel REST API client using native Fetch API.
 *
 * Security invariants:
 * - Zero AWS credentials stored or transmitted from the browser.
 * - Never falls back to hardcoded/fake findings on API failure.
 * - All mode selection ('demo' | 'live') is passed explicitly.
 */

const DEFAULT_API_BASE_URL = 'http://127.0.0.1:8000';

export const API_BASE_URL = (
  import.meta.env?.VITE_API_BASE_URL || DEFAULT_API_BASE_URL
).replace(/\/+$/, '');

export class ApiError extends Error {
  constructor(message, { status = 0, code = 'API_ERROR', detail = null } = {}) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.detail = detail;
  }
}

function buildUrl(path, params = {}) {
  const url = new URL(`${API_BASE_URL}${path}`);
  Object.entries(params).forEach(([key, value]) => {
    if (value !== undefined && value !== null && value !== '') {
      url.searchParams.set(key, String(value));
    }
  });
  return url.toString();
}

async function requestJson(path, { method = 'GET', params, body, signal } = {}) {
  const url = buildUrl(path, params);
  const headers = { Accept: 'application/json' };
  const options = { method, headers, signal };

  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
    options.body = JSON.stringify(body);
  }

  let response;
  try {
    response = await fetch(url, options);
  } catch (err) {
    if (err?.name === 'AbortError') {
      throw err;
    }
    throw new ApiError(
      `Unable to reach the CloudSentinel API at ${API_BASE_URL}. Ensure the FastAPI backend is running.`,
      { status: 0, code: 'NETWORK_ERROR' }
    );
  }

  const contentType = response.headers.get('content-type') || '';
  const isJson = contentType.includes('application/json');

  if (!response.ok) {
    let detail = null;
    if (isJson) {
      try {
        const errorBody = await response.json();
        detail = errorBody?.detail ?? null;
      } catch {
        detail = null;
      }
    }
    const message =
      typeof detail === 'string' && detail.trim()
        ? detail
        : `API request failed with HTTP ${response.status}.`;
    throw new ApiError(message, {
      status: response.status,
      code: `HTTP_${response.status}`,
      detail,
    });
  }

  if (!isJson) {
    throw new ApiError('Server returned an unexpected non-JSON response.', {
      status: response.status,
      code: 'INVALID_RESPONSE',
    });
  }

  try {
    return await response.json();
  } catch {
    throw new ApiError('Failed to parse JSON response from CloudSentinel API.', {
      status: response.status,
      code: 'INVALID_JSON',
    });
  }
}

export const apiClient = {
  getHealth({ signal } = {}) {
    return requestJson('/api/health', { signal });
  },

  getDomains({ signal } = {}) {
    return requestJson('/api/domains', { signal });
  },

  getOverview({ mode = 'demo', signal } = {}) {
    return requestJson('/api/dashboard/overview', {
      params: { mode },
      signal,
    });
  },

  getFindings({
    mode = 'demo',
    severity,
    domain,
    resourceId,
    search,
    sortBy = 'severity',
    sortOrder = 'asc',
    signal,
  } = {}) {
    return requestJson('/api/findings', {
      params: {
        mode,
        severity,
        domain,
        resource_id: resourceId,
        search,
        sort_by: sortBy,
        sort_order: sortOrder,
      },
      signal,
    });
  },

  getFindingById(findingId, { mode = 'demo', signal } = {}) {
    return requestJson(`/api/findings/${encodeURIComponent(findingId)}`, {
      params: { mode },
      signal,
    });
  },

  getReports({ mode = 'demo', signal } = {}) {
    return requestJson('/api/reports', { params: { mode }, signal });
  },

  getReportById(reportId, { mode = 'demo', signal } = {}) {
    return requestJson(`/api/reports/${encodeURIComponent(reportId)}`, {
      params: { mode },
      signal,
    });
  },

  getReportDownloadUrl(reportId, { mode = 'demo' } = {}) {
    return buildUrl(`/api/reports/${encodeURIComponent(reportId)}/download`, { mode });
  },

  createScan({ domains, region, profile, saveReport = false } = {}) {
    return requestJson('/api/scans', {
      method: 'POST',
      body: {
        domains,
        region: region || null,
        profile: profile || null,
        save_report: Boolean(saveReport),
      },
    });
  },

  getScanStatus(scanId, { signal } = {}) {
    return requestJson(`/api/scans/${encodeURIComponent(scanId)}`, { signal });
  },

  getScanResults(scanId, { signal } = {}) {
    return requestJson(`/api/scans/${encodeURIComponent(scanId)}/results`, { signal });
  },
};
