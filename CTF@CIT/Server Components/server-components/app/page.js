const metrics = [
  { label: 'Active tenants', value: '128', delta: '+8.2%' },
  { label: 'SLA coverage', value: '99.94%', delta: '+0.3%' },
  { label: 'Throughput', value: '4.8M', delta: '+12.1%' },
  { label: 'Open initiatives', value: '16', delta: '+4' }
];

const timeline = [
  {
    title: 'Regional rollout ready',
    detail: 'Governance approval completed across North America and EMEA.',
    time: '2 hours ago'
  },
  {
    title: 'Usage forecast refreshed',
    detail: 'Projected demand remains within target operating bands.',
    time: 'Today'
  },
  {
    title: 'Experience review scheduled',
    detail: 'Cross-functional workspace review is queued for the current cycle.',
    time: 'Tomorrow'
  }
];

const projects = [
  {
    name: 'Atlas Migration',
    owner: 'Platform',
    stage: 'On track'
  },
  {
    name: 'Meridian Launch',
    owner: 'Growth',
    stage: 'Reviewing'
  },
  {
    name: 'Nimbus Console',
    owner: 'Product',
    stage: 'Planning'
  }
];

export default function HomePage() {
  return (
    <main className="shell">
      <section className="hero-card glass">
        <div>
          <span className="eyebrow">Northstar Workspace</span>
          <h1>Operational clarity for teams moving at full tilt.</h1>
          <p>
            A polished command surface for status visibility, planning views, and
            cross-functional reporting.
          </p>
        </div>
        <div className="hero-grid">
          <div className="mini-panel">
            <span>Workspace health</span>
            <strong>Stable</strong>
          </div>
          <div className="mini-panel">
            <span>Connected regions</span>
            <strong>24</strong>
          </div>
          <div className="mini-panel">
            <span>Quarter target</span>
            <strong>87%</strong>
          </div>
          <div className="mini-panel">
            <span>Focus score</span>
            <strong>9.4/10</strong>
          </div>
        </div>
      </section>

      <section className="section-grid stats-grid">
        {metrics.map((item) => (
          <article className="panel" key={item.label}>
            <span>{item.label}</span>
            <strong>{item.value}</strong>
            <em>{item.delta}</em>
          </article>
        ))}
      </section>

      <section className="section-grid content-grid">
        <article className="panel wide">
          <div className="panel-header">
            <div>
              <span className="panel-kicker">Portfolio</span>
              <h2>Priority initiatives</h2>
            </div>
            <div className="pill">Current cycle</div>
          </div>
          <div className="table-shell">
            <table>
              <thead>
                <tr>
                  <th>Program</th>
                  <th>Owner</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {projects.map((project) => (
                  <tr key={project.name}>
                    <td>{project.name}</td>
                    <td>{project.owner}</td>
                    <td>
                      <span className="status-chip">{project.stage}</span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </article>

        <article className="panel side-panel">
          <div className="panel-header">
            <div>
              <span className="panel-kicker">Activity</span>
              <h2>Recent updates</h2>
            </div>
          </div>
          <div className="timeline">
            {timeline.map((item) => (
              <div className="timeline-item" key={item.title}>
                <div className="timeline-dot" />
                <div>
                  <strong>{item.title}</strong>
                  <p>{item.detail}</p>
                  <span>{item.time}</span>
                </div>
              </div>
            ))}
          </div>
        </article>
      </section>
    </main>
  );
}
