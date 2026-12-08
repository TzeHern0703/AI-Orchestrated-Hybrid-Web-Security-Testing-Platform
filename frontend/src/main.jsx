import React, { useEffect, useState } from 'react'
import { createRoot } from 'react-dom/client'
import { BrowserRouter, Routes, Route, NavLink, Link } from 'react-router-dom'
import ScansList from './pages/ScansList.jsx'
import ScanDetail from './pages/ScanDetail.jsx'
import { getTargets } from './api.js'
import { ThemeSwitch } from './components/Theme.jsx'
import Icon from './components/Icon.jsx'
import './styles.css'

// The requisition band: product, navigation, the lab's safety boundary, appearance.
function Band() {
  const [targets, setTargets] = useState([])
  useEffect(() => { getTargets().then((m) => setTargets(m.targets || [])).catch(() => {}) }, [])
  return (
    <header className="band">
      <div className="band-in">
        <Link to="/" className="brand"><Icon name="shield" className="brand-mark" /> SecPlat</Link>
        <nav className="band-nav" aria-label="Main">
          <NavLink to="/" end>Scans</NavLink>
        </nav>
        <div className="band-right">
          <span className="lab-note" title="Practice apps only, no internet access">
            <b>Sealed lab</b><span className="hide-sm">{targets.length > 0 ? ' · ' + targets.join(', ') : ' · practice apps only'}</span>
          </span>
          <ThemeSwitch />
        </div>
      </div>
    </header>
  )
}

function App() {
  return (
    <BrowserRouter>
      <Band />
      <main className="main">
        <Routes>
          <Route path="/" element={<ScansList />} />
          <Route path="/scans/:id" element={<ScanDetail />} />
        </Routes>
      </main>
    </BrowserRouter>
  )
}
createRoot(document.getElementById('root')).render(<App />)
