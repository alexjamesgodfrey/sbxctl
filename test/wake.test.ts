/** Scheduled wakes (src/core/wake.ts): reading a cron line, and deciding when one is due. */
import { describe, expect, test } from "bun:test"
import { dueNow, GRACE_SECONDS, nextCron, nextWake, parseCron, parseWhen, scheduleOf, type WakeSchedule } from "../src/core/wake.ts"

const at = (iso: string) => Date.parse(iso) / 1000
const iso = (seconds: number | null) => (seconds === null ? null : new Date(seconds * 1000).toISOString())

describe("a cron line", () => {
  test("has five fields, with lists, ranges, steps and names", () => {
    const cron = parseCron("*/15 8-10,14 1 jan-mar mon-fri")
    expect([...cron.minute]).toEqual([0, 15, 30, 45])
    expect([...cron.hour]).toEqual([8, 9, 10, 14])
    expect([...cron.month]).toEqual([1, 2, 3])
    expect([...cron.weekday]).toEqual([1, 2, 3, 4, 5])
    expect([...parseCron("5/20 * * * 7").minute]).toEqual([5, 25, 45])
    expect([...parseCron("0 0 * * 7").weekday]).toEqual([0])
  })

  test("says which part is wrong", () => {
    expect(() => parseCron("0 8 * *")).toThrow("five fields")
    expect(() => parseCron("61 8 * * *")).toThrow('"61" is not a minute (0 to 59)')
    expect(() => parseCron("0 8 * * funday")).toThrow("day of the week")
    expect(() => parseCron("0 10-8 * * *")).toThrow("runs backwards")
    expect(() => parseCron("*/0 * * * *")).toThrow("step")
  })

  test("next: the first minute that matches, in its time zone", () => {
    // Monday 2026-12-07. 08:00 in Los Angeles is 16:00 UTC in winter.
    expect(iso(nextCron("0 8 * * 1-5", "America/Los_Angeles", at("2026-12-06T12:00:00Z")))).toBe("2026-12-07T16:00:00.000Z")
    expect(iso(nextCron("0 8 * * 1-5", "UTC", at("2026-12-07T08:00:00Z")))).toBe("2026-12-08T08:00:00.000Z")
    // In summer the same line is an hour earlier in UTC.
    expect(iso(nextCron("0 8 * * *", "America/Los_Angeles", at("2026-07-01T00:00:00Z")))).toBe("2026-07-01T15:00:00.000Z")
    expect(iso(nextCron("30 2 29 2 *", "UTC", at("2026-12-06T00:00:00Z")))).toBe("2028-02-29T02:30:00.000Z")
    expect(nextCron("0 0 31 2 *", "UTC", at("2026-12-06T00:00:00Z"))).toBeNull()
  })

  test("a day of the month and a day of the week: either one", () => {
    // The 15th, or any Monday.
    expect(iso(nextCron("0 0 15 * mon", "UTC", at("2026-12-08T00:00:00Z")))).toBe("2026-12-14T00:00:00.000Z")
    expect(iso(nextCron("0 0 15 * mon", "UTC", at("2026-12-14T00:00:00Z")))).toBe("2026-12-15T00:00:00.000Z")
  })

  test("a zone that does not exist is refused", () => {
    expect(() => nextCron("0 8 * * *", "Mars/Olympus", 0)).toThrow("is not a time zone")
  })
})

describe("whether a schedule is due", () => {
  const set = at("2026-12-07T07:00:00Z")
  const weekdays: WakeSchedule = { cron: "0 8 * * 1-5", tz: "UTC", by: "dana", since: set }

  test("not before its time, then once, then not again", () => {
    expect(dueNow(weekdays, at("2026-12-07T07:59:30Z")).due).toBe(false)
    const first = dueNow(weekdays, at("2026-12-07T08:00:20Z"))
    expect(first.due).toBe(true)
    expect(first.after?.last).toBe(at("2026-12-07T08:00:20Z"))
    expect(dueNow(first.after!, at("2026-12-07T08:01:20Z")).due).toBe(false)
    expect(dueNow(first.after!, at("2026-12-08T08:00:05Z")).due).toBe(true)
  })

  test("nothing from before it was set", () => {
    expect(dueNow({ ...weekdays, since: at("2026-12-07T08:00:30Z") }, at("2026-12-07T08:00:40Z")).due).toBe(false)
  })

  test("a few minutes late still counts; hours late does not", () => {
    expect(dueNow(weekdays, at("2026-12-07T08:40:00Z")).due).toBe(true)
    const late = dueNow(weekdays, at("2026-12-07T08:00:00Z") + GRACE_SECONDS + 120)
    expect(late.due).toBe(false)
  })

  test("a single time happens once and is then forgotten", () => {
    const once: WakeSchedule = { at: at("2026-12-07T09:30:00Z"), by: "dana", since: set }
    expect(dueNow(once, at("2026-12-07T09:29:00Z")).due).toBe(false)
    const now = dueNow(once, at("2026-12-07T09:30:10Z"))
    expect(now).toMatchObject({ due: true, skipped: false, after: null })
    // With a cron line beside it, the line stays.
    const both = dueNow({ ...weekdays, at: at("2026-12-07T09:30:00Z") }, at("2026-12-07T09:30:10Z"))
    expect(both.due).toBe(true)
    expect(both.after).toMatchObject({ cron: "0 8 * * 1-5" })
    expect(both.after?.at).toBeUndefined()
  })

  test("a single time that was missed by hours is dropped, and said to be skipped", () => {
    const once: WakeSchedule = { at: at("2026-12-07T09:30:00Z"), by: "dana", since: set }
    expect(dueNow(once, at("2026-12-07T13:00:00Z"))).toMatchObject({ due: false, skipped: true, after: null })
  })

  test("what went wrong last time is forgotten by the next wake", () => {
    expect(dueNow({ ...weekdays, error: "boom" }, at("2026-12-07T08:00:20Z")).after?.error).toBeUndefined()
  })

  test("next: the sooner of the single time and the line", () => {
    expect(iso(nextWake({ ...weekdays, at: at("2026-12-07T07:30:00Z") }, set))).toBe("2026-12-07T07:30:00.000Z")
    expect(iso(nextWake(weekdays, set))).toBe("2026-12-07T08:00:00.000Z")
  })
})

describe("what a person writes", () => {
  const now = at("2026-12-06T12:00:00Z")
  test("a time from now, a time with a zone, a time in a zone", () => {
    expect(parseWhen("+90m", now)).toBe(now + 5400)
    expect(parseWhen("+2h", now)).toBe(now + 7200)
    expect(iso(parseWhen("2026-12-08T16:00Z", now))).toBe("2026-12-08T16:00:00.000Z")
    expect(iso(parseWhen("2026-12-08T08:00-08:00", now))).toBe("2026-12-08T16:00:00.000Z")
    expect(iso(parseWhen("2026-12-08T08:00", now, "America/Los_Angeles"))).toBe("2026-12-08T16:00:00.000Z")
    expect(iso(parseWhen("2026-07-08 08:00", now, "Europe/Zurich"))).toBe("2026-07-08T06:00:00.000Z")
    expect(iso(parseWhen("2027-01-01T00:30", now, "Asia/Tokyo"))).toBe("2026-12-31T15:30:00.000Z")
  })
  test("anything else is refused with what to write", () => {
    expect(() => parseWhen("tomorrow", now)).toThrow("is not a time")
  })
  test("what was kept is read back, and what is not a schedule is none", () => {
    expect(scheduleOf({ cron: "0 8 * * *", by: "dana", since: 5, junk: 1 })).toEqual({ cron: "0 8 * * *", by: "dana", since: 5 })
    expect(scheduleOf({ by: "dana" })).toBeNull()
    expect(scheduleOf(undefined)).toBeNull()
  })
})
