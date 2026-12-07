import { expect, test, type Page } from '@playwright/test'

const PAGES = ['overview', 'inventory', 'topology', 'migration', 'lab', 'reports', 'activity']

/** Fails the test on any console error or failed request, so a missing snapshot file shows up. */
function watch(page: Page) {
  const problems: string[] = []
  page.on('console', (m) => m.type() === 'error' && problems.push(`console: ${m.text()}`))
  page.on('response', (r) => r.status() >= 400 && problems.push(`${r.status()} ${r.url()}`))
  page.on('requestfailed', (r) => problems.push(`failed ${r.url()}`))
  return problems
}

test('every page loads from the recorded files, with the badge and nothing to start', async ({ page }) => {
  const problems = watch(page)
  for (const id of PAGES) {
    await page.goto(`#/${id}`)
    await expect(page.getByText('Recorded run · 7 Dec 2026'), id).toBeVisible()
    await expect(page.getByText('Loading…')).toHaveCount(0)
    await expect(page.getByRole('button', { name: /Run survey|Propose|Approve|Roll back|paid call/ })).toHaveCount(0)
    await expect(page.getByText(/Can't reach the Fieldbook API/)).toHaveCount(0)
    // Nothing wider than the screen (the phone project runs this at 412 px).
    expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth), id).toBeLessThanOrEqual(0)
  }
  expect(problems).toEqual([])
})

test('evidence opens from the inventory', async ({ page }) => {
  await page.goto('#/inventory')
  await page.getByRole('button', { name: 'Evidence' }).first().click()
  const drawer = page.getByRole('dialog')
  await expect(drawer).toBeVisible()
  await expect(drawer.getByText(/sha256/i).first()).toBeVisible()
})

test('the survey plays back service by service', async ({ page }) => {
  const problems = watch(page)
  await page.goto('#/inventory')
  await page.getByRole('button', { name: 'Replay the survey' }).click()
  await expect(page).toHaveURL(/#\/overview$/)
  await expect(page.getByText('Scanning allowlisted services')).toBeVisible()
  await expect(page.getByText('Scan complete')).toBeVisible({ timeout: 15_000 })
  await expect(page.getByText(/^8\/8 services/)).toBeVisible()
  expect(problems).toEqual([])
})

test('the analyst run plays back step by step', async ({ page }) => {
  const problems = watch(page)
  await page.goto('#/activity')
  await page.getByRole('button', { name: 'Replay this run' }).click()
  await expect(page.getByRole('button', { name: 'Replaying…' })).toBeDisabled()
  await expect(page.getByText('Searched the standards')).toBeVisible()
  await expect(page.getByRole('button', { name: 'Replay this run' })).toBeEnabled({ timeout: 15_000 })
  await expect(page.getByText('Saved the report')).toBeVisible()
  expect(problems).toEqual([])
})

test('the lab change plays back, then its rollback', async ({ page }) => {
  const problems = watch(page)
  await page.goto('#/lab')
  await page.getByRole('button', { name: 'Replay the change' }).click()
  await expect(page.getByText(/payments-api checked the original line and reloaded/)).toBeVisible({ timeout: 15_000 })
  await expect(page.getByRole('heading', { name: 'Handshake time' })).toBeVisible({ timeout: 5_000 })
  expect(problems).toEqual([])
})

test('the lab shows the recorded change read-only, without the approver name', async ({ page }) => {
  await page.goto('#/lab')
  await expect(page.getByText('This is a recorded run, so the lab is read-only.', { exact: false })).toBeVisible()
  await expect(page.getByRole('heading', { name: 'Handshake time' })).toBeVisible()
  await expect(page.getByRole('textbox')).toHaveCount(0)
  await expect(page.getByText(/\bAli\b/)).toHaveCount(0)
  await expect(page.getByText('the project owner').first()).toBeVisible()
})

test('the four exports download from the recorded files', async ({ page, request }) => {
  await page.goto('#/reports')
  const links = page.getByRole('link', { name: /download/i })
  await expect(links).toHaveCount(4)
  for (const href of await links.evaluateAll((as) => as.map((a) => (a as HTMLAnchorElement).href))) {
    const r = await request.get(href)
    expect(r.status(), href).toBe(200)
    if (href.endsWith('cbom.json')) expect((await r.json()).specVersion).toBe('1.6')
    if (href.endsWith('summary.md')) expect(await r.text()).toContain('approved by the project owner')
  }
})
