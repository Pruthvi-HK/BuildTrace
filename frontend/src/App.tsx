function App() {
  return (
    <main className="shell">
      <aside className="sidebar" aria-label="Main navigation">
        <a className="brand" href="/" aria-label="BuildTrace home">
          <span className="brand-mark">B</span>
          <span>BuildTrace</span>
        </a>
        <p className="nav-label">WORKSPACE</p>
        <a className="nav-item active" href="#projects">Projects</a>
        <a className="nav-item muted" href="#activity" aria-disabled="true">Activity</a>
        <div className="sidebar-bottom">Project work, made visible.</div>
      </aside>
      <section className="content" id="projects">
        <header className="topbar">
          <span className="eyebrow">YOUR WORKSPACE</span>
          <span className="avatar" aria-label="Account">U</span>
        </header>
        <div className="page-heading">
          <div>
            <p className="eyebrow">OVERVIEW</p>
            <h1>Your projects</h1>
            <p className="subheading">Plan the work. Keep the proof. Make progress together.</p>
          </div>
          <button className="primary-button" type="button" disabled title="Project creation is being connected">
            <span aria-hidden="true">＋</span> New project
          </button>
        </div>
        <section className="welcome-card" aria-labelledby="welcome-title">
          <div className="card-art" aria-hidden="true"><span>01</span><span>BUILD<br />TOGETHER</span></div>
          <div className="welcome-copy">
            <span className="pill">A clearer way to collaborate</span>
            <h2 id="welcome-title">Every project starts<br />with a good plan.</h2>
            <p>Bring your team, milestones, tasks and work evidence into one shared space.</p>
            <button type="button" className="text-button" disabled>Get started <span aria-hidden="true">→</span></button>
          </div>
          <div className="welcome-index" aria-hidden="true">BT / 001</div>
        </section>
        <div className="section-title">
          <div><h2>Project space</h2><p>Your active work will appear here.</p></div>
          <span className="count">0 projects</span>
        </div>
        <div className="empty-card">
          <div className="empty-icon" aria-hidden="true">⌂</div>
          <h3>Nothing here yet</h3>
          <p>Create a project to give your team a home for plans, tasks and progress.</p>
          <button className="secondary-button" type="button" disabled>Start a project</button>
        </div>
        <footer>BUILDTRACE <span>•</span> PROJECT WORKSPACE</footer>
      </section>
    </main>
  )
}

export default App
