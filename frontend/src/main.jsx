import React, { useEffect, useState } from 'react'
import { createRoot } from 'react-dom/client'
import { BrowserRouter, Routes, Route, NavLink, Link } from 'react-router-dom'
import ScansList from './pages/ScansList.jsx'
import ScanDetail from './pages/ScanDetail.jsx'
import { getTargets } from './api.js'
import { ThemeSwitch } from './components/Theme.jsx'
import './styles.css'

function Sidebar() {
  const [targets, setTargets] = useState([])
  useEffect(() => { getTargets().then((m) => setTargets(m.targets || [])).catch(() => {}) }, [])
  return (
    <aside className="side">
      <Link to="/" className="brand"><span className="logo" aria-hidden>◆</span> SecPlat</Link>
      <p className="side-sub">AI-orchestrated hybrid web security testing</p>
      <nav className="side-nav">
        <NavLink to="/" end>Scans</NavLink>
      </nav>
      <div className="side-lab">
        <div className="side-lab-h"><span className="dot dot-ok" /> Sealed lab</div>
        <p>Practice apps only, no internet access.</p>
        {targets.length > 0 && <p className="side-targets">Targets: {targets.join(', ')}</p>}
      </div>
      <div className="side-appearance">
        <span className="side-label">Appearance</span>
        <ThemeSwitch />
      </div>
    </aside>
  )
}

function App() {
  return (
    <BrowserRouter>
      <div className="app">
        <Sidebar />
        <main className="main">
          <Routes>
            <Route path="/" element={<ScansList />} />
            <Route path="/scans/:id" element={<ScanDetail />} />
          </Routes>
        </main>
      </div>
    </BrowserRouter>
  )
}
createRoot(document.getElementById('root')).render(<App />)
