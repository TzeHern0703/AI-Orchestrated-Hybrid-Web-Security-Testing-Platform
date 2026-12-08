import React, { useEffect, useState } from 'react'
import Icon from './Icon.jsx'

// Appearance: light / dark / auto (follow the OS). The choice is a per-viewer convenience
// kept in localStorage; index.html applies it before first paint, so there is no flash.
const KEY = 'theme'
const OPTIONS = [
  ['light', 'sun', 'Light'],
  ['dark', 'moon', 'Dark'],
  ['system', 'auto', 'Auto'],
]

function readTheme() {
  try {
    const t = localStorage.getItem(KEY)
    return t === 'light' || t === 'dark' ? t : 'system'
  } catch { return 'system' }
}

export function applyTheme(theme) {
  const root = document.documentElement
  if (theme === 'light' || theme === 'dark') root.setAttribute('data-theme', theme)
  else root.removeAttribute('data-theme')
}

export function ThemeSwitch() {
  const [theme, setTheme] = useState(readTheme)
  useEffect(() => {
    applyTheme(theme)
    try {
      if (theme === 'system') localStorage.removeItem(KEY)
      else localStorage.setItem(KEY, theme)
    } catch { /* storage blocked: still applies for this visit */ }
  }, [theme])
  return (
    <div className="theme-switch" role="radiogroup" aria-label="Appearance">
      {OPTIONS.map(([value, icon, label]) => (
        <button key={value} type="button" role="radio" aria-checked={theme === value}
          className={'theme-opt' + (theme === value ? ' theme-on' : '')} onClick={() => setTheme(value)}>
          <Icon name={icon} /> <span className="theme-label">{label}</span>
        </button>
      ))}
    </div>
  )
}
