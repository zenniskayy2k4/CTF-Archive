const themeToggle = document.querySelector('[data-theme-toggle]');
const themeIcon = document.querySelector('[data-theme-icon]');
const API = {
  me: '/api/me',
  comments: bookId => `/api/books/${bookId}/comments`
};

async function loadMe() {
  try {
    const response = await fetch(API.me);
    if (!response.ok) {
      return;
    }

    const me = await response.json();
    document.documentElement.dataset.viewerRole = me.role;
    document.documentElement.dataset.viewerName = me.username;
  } catch {
    // Login state is optional for public pages.
  }
}

function setTheme(theme) {
  document.documentElement.dataset.theme = theme;
  try {
    localStorage.setItem('theme', theme);
  } catch {
    // Ignore storage failures; the page-level theme still changes.
  }

  if (themeIcon) {
    themeIcon.textContent = theme === 'dark' ? '☀' : '☾';
  }
}

if (themeToggle) {
  setTheme(document.documentElement.dataset.theme || 'light');
  themeToggle.addEventListener('click', () => {
    const nextTheme = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
    setTheme(nextTheme);
  });
}

loadMe();

const pendingSubmission = document.querySelector('.submission[data-book-status="pending"][data-is-owner="true"]');
if (pendingSubmission) {
  setTimeout(() => {
    window.location.reload();
  }, 2500);
}

document.addEventListener('submit', async event => {
  const form = event.target.closest('.comment-form');
  if (!form) {
    return;
  }

  event.preventDefault();
  const textarea = form.querySelector('textarea[name="content"]');
  const content = textarea.value.trim();
  if (!content) {
    return;
  }

  const response = await fetch(API.comments(form.dataset.bookId), {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json'
    },
    body: JSON.stringify({ content })
  });

  if (response.ok) {
    window.location.reload();
  }
});
