import React from 'react'
import { createRoot } from 'react-dom/client'
import { BrowserRouter, Routes, Route, NavLink, Link } from 'react-router-dom'
import Home from './pages/Home.jsx'
import ScansList from './pages/ScansList.jsx'
import ScanDetail from './pages/ScanDetail.jsx'
import { ThemeSwitch } from './components/Theme.jsx'
import Icon from './components/Icon.jsx'
import './styles.css'

// The top bar: product, navigation, the lab's safety boundary, appearance.
function TopBar() {
  return (
    <header className="bar">
      <div className="bar-in">
        <Link to="/" className="brand"><Icon name="shield" className="brand-mark" /> SecPlat</Link>
        <nav className="bar-nav" aria-label="Main">
          <NavLink to="/" end>Apps</NavLink>
          <NavLink to="/scans">All checks</NavLink>
          <a href="/flag-capture.html" title="Animated demo of an AI capturing a flag (scripted, not a real scan)">Demo</a>
        </nav>
        <div className="bar-right">
          <span className="lab-note" title="Every check runs inside an isolated lab with no internet access">
            <Icon name="shield" /><span><b>Sealed lab</b><span className="hide-sm"> · practice apps only</span></span>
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
      <TopBar />
      <main className="main">
        <Routes>
          <Route path="/" element={<Home />} />
          <Route path="/scans" element={<ScansList />} />
          <Route path="/scans/:id" element={<ScanDetail />} />
        </Routes>
      </main>
    </BrowserRouter>
  )
}
createRoot(document.getElementById('root')).render(<App />)
