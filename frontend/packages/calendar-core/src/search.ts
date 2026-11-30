import type { ObjectIdKey } from '@kutup/crypto/accountRoots'
import type { MasterKeys } from '@kutup/crypto/masterKeys'
import type { MailAccount } from '@kutup/mail-core/api'
import { SealedStore } from '@kutup/mail-core/contentSearch'
import { createMailSearch, mailSearchStoreName, type IndexDoc, type MailSearchIndex, type SealedRecord } from '@kutup/mail-core/searchWasm'
import api from '@kutup/session/client'
import { PERMISSION, loadEvent, openEvent, type Calendar, type CalendarEvent, type EventRow } from './api'

// Calendar's search (docs/plans/calendar.md, "Search"): events are end to end
// encrypted, so the browser keeps an encrypted index of their words, as
// Mail's body search does (the same engine and store), and answers searches
// itself: the server never learns what was searched or what matched. Turned
// on in Settings; built once, then kept current from each calendar's list of
// event revisions.

const KEY_ID = 'store-key'
const STATE = 'state'
const PERIODS_AT_ONCE = 12
/** Events opened before the progress is saved. */
const BATCH = 50

/** What a search finds: enough to list it and open its details. */
export interface SearchHit {
  eventId: string
  calendarId: string
  title: string
  startUtc: string
  endUtc: string
  fullDay: boolean
}

/** One page of `events/revisions`: `[id, revision, sharedRevision]` per event. */
interface RevisionsPage {
  events: [string, number, number][]
  next: string | null
}

/** One event held: its revisions (own, shared) and its start (which finds its period). */
type Held = [number, number, number]

interface CalendarState {
  /** Indexed to the end once; afterwards kept current from the revisions. */
  done: boolean
  /** Where the first indexing goes on (the export's paging). */
  cursor: string | null
  held: Record<string, Held>
}

interface State {
  enabled: boolean
  calendars: Record<string, CalendarState>
}

export type SearchStatus = 'off' | 'building' | 'ready'

export interface SearchState {
  status: SearchStatus
  indexed: number
  /** Bumped when what searches find changed. */
  revision: number
}

const FRESH: State = { enabled: false, calendars: {} }

/** The words an event is found by: title, place, description, organizer, guests. */
export function words(event: CalendarEvent): string {
  const fields = event.fields
  const people = (event.attendees ?? []).flatMap((attendee) => [attendee.name ?? '', attendee.email])
  return [fields.summary, fields.location, fields.description, event.organizer, ...people].filter(Boolean).join('\n')
}

export function docOf(event: CalendarEvent): IndexDoc {
  const hit: SearchHit = {
    eventId: event.id,
    calendarId: event.calendarId,
    title: event.fields.summary ?? '',
    startUtc: event.startUtc,
    endUtc: event.endUtc,
    fullDay: event.fullDay,
  }
  return { id: event.id, timeMs: Date.parse(event.startUtc), meta: JSON.stringify(hit), text: words(event) }
}

/** One account's calendar search in this browser. */
export class CalendarSearch {
  private state: State = FRESH
  private store: SealedStore | null = null
  private index: MailSearchIndex | null = null
  private syncing: Promise<void> | null = null
  private revision = 0
  private listeners = new Set<() => void>()
  private snapshot: SearchState = { status: 'off', indexed: 0, revision: 0 }

  private constructor(
    private readonly masterKeys: MasterKeys,
    private readonly binding: string,
    private readonly dbName: string,
  ) {}

  /** Named by an HMAC under a key from the object-id root, as Mail's (its own database). */
  static async open(masterKeys: MasterKeys, objectIdKey: ObjectIdKey, binding: string): Promise<CalendarSearch> {
    const search = new CalendarSearch(masterKeys, binding, `kutup.calendar.search:${await mailSearchStoreName(objectIdKey)}`)
    await search.locked(() => Promise.resolve())
    return search
  }

  subscribe(listener: () => void): () => void {
    this.listeners.add(listener)
    return () => this.listeners.delete(listener)
  }

  current(): SearchState {
    return this.snapshot
  }

  private publish() {
    const indexed = Object.values(this.state.calendars).reduce((sum, calendar) => sum + Object.keys(calendar.held).length, 0)
    // Building: a calendar's first indexing is not done (or nothing was
    // indexed yet while a sync runs). Following changes later is quick and
    // leaves the index ready to search, so it says so.
    const calendars = Object.values(this.state.calendars)
    const building = this.state.enabled && (calendars.some((calendar) => !calendar.done) || (calendars.length === 0 && this.syncing !== null))
    this.snapshot = { status: !this.state.enabled ? 'off' : building ? 'building' : 'ready', indexed, revision: this.revision }
    for (const listener of this.listeners) listener()
  }

  /** Runs `work` holding the index's lock in every tab, on the state as stored now. */
  private async locked<T>(work: () => Promise<T>): Promise<T> {
    const run = async () => {
      await this.attach()
      await this.load()
      return work()
    }
    if (typeof navigator !== 'undefined' && 'locks' in navigator) return navigator.locks.request(`${this.dbName}:write`, run)
    return run()
  }

  private async attach(): Promise<void> {
    if (this.store && this.index) return
    const store = await SealedStore.open(this.dbName, () => {
      if (this.store === store) {
        this.store = null
        this.index?.free()
        this.index = null
      }
    })
    const wrapped = (await store.get([KEY_ID])).get(KEY_ID)
    let index: MailSearchIndex
    try {
      index = await createMailSearch(this.masterKeys, this.binding, wrapped)
    } catch (error) {
      store.close()
      if (!wrapped) throw error
      // A store key that does not open: the index is made again.
      await SealedStore.remove(this.dbName)
      return this.attach()
    }
    const current = index.wrappedStoreKey()
    if (!wrapped || !sameBytes(wrapped, current)) await store.put([{ id: KEY_ID, sealed: current }])
    this.store = store
    this.index = index
  }

  private async load(): Promise<void> {
    const index = this.index!
    const found = await this.store!.get([index.directoryId(), index.recordId(STATE)])
    index.openDirectory(found.get(index.directoryId()))
    const sealed = found.get(index.recordId(STATE))
    const plain = sealed ? index.openRecord(STATE, sealed) : undefined
    this.state = plain ? (JSON.parse(new TextDecoder().decode(plain)) as State) : FRESH
    this.publish()
  }

  private async save(changed: SealedRecord[] = [], found = false): Promise<void> {
    const index = this.index!
    await this.store!.put([...changed, index.sealRecord(STATE, new TextEncoder().encode(JSON.stringify(this.state)))])
    if (found) this.revision += 1
    this.publish()
  }

  /** Turns search on (and builds the index) or off (the index stays, kept current only while on). */
  async setEnabled(enabled: boolean): Promise<void> {
    await this.locked(async () => {
      this.state = { ...this.state, enabled }
      await this.save()
    })
  }

  /** Removes the index from this browser (Settings, "Delete local search data"). */
  async deleteData(): Promise<void> {
    await this.locked(async () => {
      this.store?.close()
      this.store = null
      this.index?.free()
      this.index = null
      await SealedStore.remove(this.dbName)
      this.state = FRESH
      this.revision += 1
      this.publish()
    })
  }

  /**
   * Brings the index up to the calendars read now: builds what was never
   * indexed, then follows each calendar's revisions; drops calendars no
   * longer read. One sync at a time.
   */
  sync(account: MailAccount, calendars: Calendar[]): Promise<void> {
    if (!this.syncing) {
      this.syncing = this.runSync(account, calendars).finally(() => {
        this.syncing = null
        this.publish()
      })
      this.publish()
    }
    return this.syncing
  }

  private async runSync(account: MailAccount, calendars: Calendar[]): Promise<void> {
    // The state as stored now (another tab may have turned search on or off).
    await this.locked(() => Promise.resolve())
    if (!this.state.enabled) return
    const readable = calendars.filter((calendar) => (calendar.permissions & PERMISSION.read) !== 0)
    const ids = new Set(readable.map((calendar) => calendar.id))
    await this.locked(async () => {
      for (const id of Object.keys(this.state.calendars)) if (!ids.has(id)) await this.dropCalendar(id)
    })
    for (const calendar of readable) {
      const state = this.state.calendars[calendar.id]
      if (!state || !state.done) await this.build(account, calendar)
      else await this.follow(account, calendar)
    }
  }

  private async dropCalendar(calendarId: string): Promise<void> {
    const held = this.state.calendars[calendarId]?.held ?? {}
    const gone = Object.entries(held).map(([id, [, , timeMs]]) => ({ id, timeMs }))
    const index = this.index!
    const changed = gone.length ? index.remove(gone, await this.store!.load(index.planRemove(gone))) : []
    const calendars = { ...this.state.calendars }
    delete calendars[calendarId]
    this.state = { ...this.state, calendars }
    await this.save(changed, gone.length > 0)
  }

  /** The first indexing of a calendar, page by page; it carries on after a reload. */
  private async build(account: MailAccount, calendar: Calendar): Promise<void> {
    for (;;) {
      const cursor = this.state.calendars[calendar.id]?.cursor ?? null
      const { data } = await api.get<{ events: EventRow[]; next: string | null }>(`/calendar/calendars/${encodeURIComponent(calendar.id)}/events/all`, {
        params: { ...(cursor ? { afterId: cursor } : {}), limit: BATCH },
      })
      const opened: { event: CalendarEvent; row: EventRow }[] = []
      for (const row of data.events) {
        try {
          opened.push({ event: await openEvent(account, calendar, row), row })
        } catch {
          // An event that does not open is left out of the index.
        }
      }
      const done = await this.locked(async () => {
        if (!this.state.enabled) return true
        const previous = this.state.calendars[calendar.id] ?? { done: false, cursor: null, held: {} }
        const fresh = opened.filter(({ row }) => !previous.held[row.id])
        const docs = fresh.map(({ event }) => docOf(event))
        const index = this.index!
        const changed = docs.length ? index.add(docs, await this.store!.load(index.planAdd(docs))) : []
        const held = { ...previous.held }
        for (const { event, row } of fresh) held[row.id] = [row.revision, row.sharedRevision ?? 0, Date.parse(event.startUtc)]
        this.state = {
          ...this.state,
          calendars: { ...this.state.calendars, [calendar.id]: { done: data.next === null, cursor: data.next, held } },
        }
        await this.save(changed, docs.length > 0)
        return data.next === null
      })
      if (done) return
    }
  }

  /** A calendar indexed before: events new or changed since read again, gone ones dropped. */
  private async follow(account: MailAccount, calendar: Calendar): Promise<void> {
    const listed = new Map<string, [number, number]>()
    let after: string | null = null
    for (;;) {
      const page: { data: RevisionsPage } = await api.get<RevisionsPage>(`/calendar/calendars/${encodeURIComponent(calendar.id)}/events/revisions`, {
        params: after ? { afterId: after } : {},
      })
      const data = page.data
      for (const [id, revision, shared] of data.events) listed.set(id, [revision, shared])
      if (!data.next) break
      after = data.next
    }
    const { gone, wanted } = revisionChanges(this.state.calendars[calendar.id]?.held ?? {}, listed)
    if (!gone.length && !wanted.length) return
    const opened: CalendarEvent[] = []
    for (const id of wanted) {
      try {
        opened.push(await loadEvent(account, calendar, id))
      } catch {
        // Gone meanwhile, or does not open: left out.
      }
    }
    await this.locked(async () => {
      if (!this.state.enabled) return
      const index = this.index!
      const before = this.state.calendars[calendar.id]?.held ?? {}
      const out = gone.filter((id) => before[id]).map((id) => ({ id, timeMs: before[id][2] }))
      let changed = out.length ? index.remove(out, await this.store!.load(index.planRemove(out))) : []
      if (changed.length) await this.store!.put(changed)
      const docs = opened.map(docOf)
      changed = docs.length ? index.add(docs, await this.store!.load(index.planAdd(docs))) : []
      const next = { ...before }
      for (const id of gone) delete next[id]
      for (const event of opened) {
        const numbers = listed.get(event.id)
        if (numbers) next[event.id] = [numbers[0], numbers[1], Date.parse(event.startUtc)]
      }
      this.state = { ...this.state, calendars: { ...this.state.calendars, [calendar.id]: { done: true, cursor: null, held: next } } }
      await this.save(changed, true)
    })
  }

  /** Every event whose words hold all of `query`'s, by start. */
  async search(query: string): Promise<SearchHit[]> {
    if (!query.trim()) return []
    return this.locked(async () => {
      const index = this.index!
      const out: SearchHit[] = []
      let before: number | undefined
      for (;;) {
        const periods = index.nextPeriods(before, PERIODS_AT_ONCE)
        if (!periods.length) break
        const { found, needed } = index.search(query, periods, await this.store!.load(index.planSearch(query, periods)))
        for (const hit of found.length ? index.hits(found, await this.store!.load(needed)) : []) {
          try {
            out.push(JSON.parse(hit.meta) as SearchHit)
          } catch {
            // A row that does not read is left out.
          }
        }
        before = periods[periods.length - 1]
      }
      return out.sort((a, b) => a.startUtc.localeCompare(b.startUtc))
    })
  }
}

/**
 * What a calendar's revisions say against what the index holds: `gone`, the
 * held events deleted or changed (their old words come out); `wanted`, the
 * events new or changed (read and indexed again). An event's own revision and
 * its shared part's (a guest's view) are both compared.
 */
export function revisionChanges(
  held: Record<string, readonly [number, number, number]>,
  listed: ReadonlyMap<string, readonly [number, number]>,
): { gone: string[]; wanted: string[] } {
  const same = (id: string) => {
    const now = listed.get(id)
    return now !== undefined && held[id] !== undefined && now[0] === held[id][0] && now[1] === held[id][1]
  }
  return {
    gone: Object.keys(held).filter((id) => !same(id)),
    wanted: [...listed.keys()].filter((id) => !same(id)),
  }
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((byte, i) => byte === b[i])
}
