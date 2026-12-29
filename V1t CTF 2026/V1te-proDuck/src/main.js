import './styles.css';

const photos = [
  {
    id: 'duck-white-utah',
    title: 'White Duck on Lawn',
    author: 'pond_watcher',
    location: 'Backyard Pond',
    date: '2025-07-14',
    src: '/ducks/white-duck.jpg',
    tags: ['white-duck', 'lawn', 'sunny'],
    description:
      'A clean and calm duck profile shot used by proDuck moderators for the landing gallery.',
  },
  {
    id: 'mallard-pair',
    title: 'Mallard Pair Near Water',
    author: 'quack_lens',
    location: 'Riverside Walk',
    date: '2025-08-03',
    src: '/ducks/mallard-pair.jpg',
    tags: ['mallard', 'pair', 'river'],
    description:
      'Two ducks standing near the waterline. This post is marked as community verified.',
  },
];

const app = document.querySelector('#app');

function photoCard(photo) {
  const tags = photo.tags.map((tag) => `<span class="tag">#${tag}</span>`).join('');

  return `
    <article class="photo-card">
      <div class="photo-frame">
        <img src="${photo.src}" alt="${photo.title}" loading="lazy" />
      </div>
      <div class="photo-content">
        <div class="photo-topline">
          <span>${photo.date}</span>
          <span>${photo.location}</span>
        </div>
        <h3>${photo.title}</h3>
        <p>${photo.description}</p>
        <div class="author-row">
          <span>Shared by @${photo.author}</span>
          <button type="button" aria-label="Like ${photo.title}">Quack +1</button>
        </div>
        <div class="tags">${tags}</div>
      </div>
    </article>
  `;
}

app.innerHTML = `
  <header class="hero">
    <nav class="nav">
      <a class="brand" href="#top" aria-label="V1te proDuck home">
        <span class="brand-icon">🦆</span>
        <span>V1te proDuck</span>
      </a>
      <div class="nav-links">
        <a href="#gallery">Gallery</a>
        <a href="#upload">Upload</a>
        <a href="#ops">Ops Notes</a>
      </div>
    </nav>

    <section id="top" class="hero-grid">
      <div class="hero-copy">
        <p class="eyebrow">Static Vite duck photo sharing</p>
        <h1>Share ducks. Keep secrets out of the pond.</h1>
        <p>
          proDuck is a tiny community gallery for duck photos. The public branch was
          cleaned for release after a rushed upstream maintenance window.
        </p>
        <div class="hero-actions">
          <a class="button primary" href="#gallery">Browse ducks</a>
          <a class="button ghost" href="https://github.com/jimmydev367/V1te-proDuck" rel="noreferrer">View repository</a>
        </div>
      </div>
      <aside class="terminal" aria-label="release terminal">
        <div class="terminal-bar">
          <span></span><span></span><span></span>
        </div>
        <pre><code>$ npm run build
vite build completed
$ git status
public branch clean
$ cat flag.txt
V1t{this_is_only_a_decoy_duck}</code></pre>
      </aside>
    </section>
  </header>

  <main>
    <section id="gallery" class="section">
      <div class="section-heading">
        <p class="eyebrow">Community feed</p>
        <h2>Fresh duck posts</h2>
        <p>All posts are served from static assets. No backend. No database. Just ducks.</p>
      </div>
      <div class="gallery">
        ${photos.map(photoCard).join('')}
      </div>
    </section>

    <section id="upload" class="section upload-panel">
      <div>
        <p class="eyebrow">Mock uploader</p>
        <h2>Submit a duck photo</h2>
        <p>
          Uploads are disabled in this static demo. Moderators publish approved photos
          through pull requests after checking metadata and attribution.
        </p>
      </div>
      <form class="mock-form" aria-label="mock upload form">
        <label>
          Display name
          <input type="text" placeholder="duck_hunter_404" disabled />
        </label>
        <label>
          Photo URL
          <input type="url" placeholder="https://example.com/duck.jpg" disabled />
        </label>
        <button type="button" disabled>Static demo only</button>
      </form>
    </section>

    <section id="ops" class="section ops-grid">
      <div class="ops-card">
        <h2>Repository ops note</h2>
        <p>
          The maintainers say the upstream branch is clean now. They also say the old
          release metadata was removed before launch.
        </p>
        <code>main: public-clean-release</code>
      </div>
      <div class="ops-card warning">
        <h2>Moderator reminder</h2>
        <p>
          Never publish private author profiles, phone numbers, emails, or social links
          in a public repository.
        </p>
        <code>policy: redact-before-push</code>
      </div>
    </section>
  </main>

  <footer class="footer">
    <span>V1te proDuck</span>
    <span>Built as a static gallery. History is a pond with ripples.</span>
  </footer>
`;
