(function () {
  const DEFAULT_BASE = 'http://localhost:3000/api';

  function getAuth() {
    return window.CSAuth || null;
  }

  function buildHeaders(options) {
    const headers = {
      'Content-Type': 'application/json'
    };
    const auth = getAuth();
    const state = auth && typeof auth.getState === 'function' ? auth.getState() : null;
    const token = options?.admin
      ? state?.adminToken
      : state?.userToken;

    if (token) headers.Authorization = `Bearer ${token}`;
    return headers;
  }

  async function request(path, options) {
    const query = options?.query ? `?${new URLSearchParams(options.query).toString()}` : '';
    try {
      const response = await fetch(`${DEFAULT_BASE}${path}${query}`, {
        method: options?.method || 'POST',
        headers: buildHeaders(options),
        body: options?.payload ? JSON.stringify(options.payload) : undefined
      });
      return await response.json();
    } catch (error) {
      return null;
    }
  }

  window.CSApi = {
    baseUrl: DEFAULT_BASE,
    signup(name, email, password) {
      return request('/auth/signup', {
        payload: { name, email, password }
      });
    },
    login(email, password) {
      return request('/auth/login', {
        payload: { email, password }
      });
    },
    requestReset(email) {
      return request('/auth/request-reset', {
        payload: { email }
      });
    },
    completeReset(email, resetCode, newPassword, confirmPassword) {
      return request('/auth/complete-reset', {
        payload: { email, resetCode, newPassword, confirmPassword }
      });
    },
    scanWebsite(url, userEmail) {
      return request('/scan/website', {
        payload: { url, userEmail }
      });
    },
    scanPayment(upiId, message, userEmail) {
      return request('/scan/payment', {
        payload: { upiId, message, userEmail }
      });
    },
    scanOtp(message, userEmail) {
      return request('/scan/otp', {
        payload: { message, userEmail }
      });
    },
    scanPassword(password, userEmail) {
      return request('/scan/password', {
        payload: { password, userEmail }
      });
    },
    scanEmail(sender, subject, body, userEmail) {
      return request('/scan/email', {
        payload: { sender, subject, body, userEmail }
      });
    },
    getUserData() {
      return request('/user/data', {
        method: 'GET'
      });
    },
    submitComplaint(payload) {
      return request('/user/complaints', {
        payload
      });
    },
    submitFeedback(payload) {
      return request('/user/feedback', {
        payload
      });
    },
    adminLogin(email, password) {
      return request('/admin/login', {
        payload: { email, password },
        admin: true
      });
    },
    adminLogout() {
      return request('/admin/logout', {
        admin: true
      });
    },
    getAdminStats() {
      return request('/admin/stats', {
        method: 'GET',
        admin: true
      });
    }
  };
})();
