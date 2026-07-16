(function () {
  const auth = window.CSAuth;

  document.addEventListener('DOMContentLoaded', () => {
    document.getElementById('menuToggle')?.addEventListener('click', () => {
      document.getElementById('navLinks')?.classList.toggle('open');
    });

    const state = auth.getState();
    const loginLink = document.querySelector('.nav-login');
    const supportLoginLink = document.querySelector('.support-link.secondary');
    const userBadge = document.getElementById('navUserBadge');
    const navLinks = document.getElementById('navLinks');
    if (state.currentUser) {
      if (userBadge) {
        userBadge.textContent = `Welcome, ${state.currentUser.name}`;
        userBadge.classList.remove('hidden');
      }
      if (loginLink) {
        loginLink.textContent = 'Dashboard';
        loginLink.setAttribute('href', 'dashboard.html');
      }
      if (supportLoginLink) {
        supportLoginLink.textContent = 'Open Dashboard';
        supportLoginLink.setAttribute('href', 'dashboard.html');
      }
      if (navLinks && !document.getElementById('logoutEverywhereBtn')) {
        const logoutLink = document.createElement('a');
        logoutLink.href = 'index.html';
        logoutLink.id = 'logoutEverywhereBtn';
        logoutLink.className = 'nav-logout-link';
        logoutLink.textContent = 'Logout';
        navLinks.appendChild(logoutLink);
      }
      auth.mountThemeToggle?.();
    } else if (userBadge) {
      userBadge.classList.add('hidden');
    }

    auth.mountThemeToggle?.();

    document.getElementById('logoutEverywhereBtn')?.addEventListener('click', (event) => {
      event.preventDefault();
      auth.logout();
      window.location.href = 'index.html';
    });

    document.querySelectorAll('.feature-tile[data-target]').forEach((tile) => {
      tile.addEventListener('click', () => {
        const target = tile.getAttribute('data-target');
        const currentState = auth.getState();
        if (currentState.currentUser) {
          window.location.href = target;
          return;
        }
        auth.setPendingFeature(target);
        window.location.href = 'login.html';
      });
    });
  });
})();
