import { render, screen, fireEvent } from '@testing-library/react'
import { expect, test, beforeEach } from 'vitest'
import { ThemeSwitch } from '../components/Theme.jsx'

const root = document.documentElement
beforeEach(() => { localStorage.clear(); root.removeAttribute('data-theme') })

test('defaults to Auto (follows the system): no forced theme', () => {
  render(<ThemeSwitch />)
  expect(screen.getByRole('radio', { name: /Auto/ }).getAttribute('aria-checked')).toBe('true')
  expect(root.hasAttribute('data-theme')).toBe(false)
})

test('Dark applies and is remembered; Auto clears it again', () => {
  const { unmount } = render(<ThemeSwitch />)
  fireEvent.click(screen.getByRole('radio', { name: /Dark/ }))
  expect(root.getAttribute('data-theme')).toBe('dark')
  expect(localStorage.getItem('theme')).toBe('dark')
  unmount()

  render(<ThemeSwitch />) // a later visit starts in dark
  expect(screen.getByRole('radio', { name: /Dark/ }).getAttribute('aria-checked')).toBe('true')
  fireEvent.click(screen.getByRole('radio', { name: /Auto/ }))
  expect(root.hasAttribute('data-theme')).toBe(false)
  expect(localStorage.getItem('theme')).toBeNull()
})
