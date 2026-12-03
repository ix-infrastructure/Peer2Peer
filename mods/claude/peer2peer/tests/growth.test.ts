// Copyright 2026 Ix Infrastructure Inc.

// The shared `growth()` timing helper (world.ts) must fail a quadratic scan, not only pass linear ones:
// each attempt's median ratio has to stay at or above GROWTH_LIMIT for a quadratic call, so the
// lowest of them (what growth() returns) does too.

import { describe, expect, test } from 'claude-code/testing'

import { GROWTH_LIMIT, growth } from './world'

describe('growth(): the linear-time check has teeth', () => {
  let sink = 0
  // About 16x from n to 4n. `sink` keeps the loops from being removed.
  const quadratic = (n: number) => {
    const s = 'ab'.repeat(n / 2)
    for (let i = 0; i < s.length; i++) for (let j = i; j < s.length; j++) sink += s.charCodeAt(j)
  }
  const linear = (n: number) => {
    const s = 'ab'.repeat(n / 2)
    for (let i = 0; i < s.length; i++) sink += s.charCodeAt(i)
  }

  test('a quadratic call fails the limit', { timeoutMs: 60_000 }, () => {
    expect(growth(quadratic, 400).ratio).toBeGreaterThanOrEqual(GROWTH_LIMIT)
    expect(sink).toBeGreaterThan(0)
  })

  test('a linear call passes it', () => {
    expect(growth(linear, 25_000).ratio).toBeLessThan(GROWTH_LIMIT)
  })
})
