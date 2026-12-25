import { afterEach, describe, expect, it, vi } from 'vitest'
import { api } from './App.jsx'

describe('api', () => {
  afterEach(() => {
    sessionStorage.clear()
    vi.unstubAllGlobals()
  })

  it('clears an expired token and emits an unauthorized event', async () => {
    sessionStorage.setItem('access_token', 'expired-token')
    const unauthorized = vi.fn()
    window.addEventListener('recruittrack:unauthorized', unauthorized)
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(
      JSON.stringify({ detail: 'Access token has been revoked' }),
      {
        status: 401,
        headers: { 'Content-Type': 'application/json' },
      },
    )))

    await expect(api('/api/auth/me')).rejects.toThrow('Access token has been revoked')
    expect(sessionStorage.getItem('access_token')).toBeNull()
    expect(unauthorized).toHaveBeenCalledOnce()
  })
})
