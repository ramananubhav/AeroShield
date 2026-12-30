/**
 * Shared IST (Asia/Kolkata, UTC+05:30) timestamp formatters for the UI.
 * Backend storage, APIs, and forensic hashes remain canonical UTC ISO-8601.
 */

export const IST_TIMEZONE = "Asia/Kolkata";

const TIME_FMT = new Intl.DateTimeFormat("en-GB", {
  timeZone: IST_TIMEZONE,
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  hour12: false,
});

const DATE_TIME_FMT = new Intl.DateTimeFormat("en-GB", {
  timeZone: IST_TIMEZONE,
  day: "2-digit",
  month: "2-digit",
  year: "numeric",
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  hour12: false,
});

function formatDateTime(d: Date, suffix = true): string {
  if (Number.isNaN(d.getTime())) return "—";
  return suffix ? `${DATE_TIME_FMT.format(d)} IST` : DATE_TIME_FMT.format(d);
}

function formatClock(d: Date, opts?: { withMs?: boolean; suffix?: boolean }): string {
  if (Number.isNaN(d.getTime())) return "—";
  const suffix = opts?.suffix ?? true;
  const base = TIME_FMT.format(d);
  const withMs = opts?.withMs ? `${base}.${String(d.getMilliseconds()).padStart(3, "0")}` : base;
  return suffix ? `${withMs} IST` : withMs;
}

export function formatIstTime(tsSeconds?: number | null, opts?: { withMs?: boolean; suffix?: boolean }): string {
  if (tsSeconds == null || !Number.isFinite(tsSeconds)) return "—";
  return formatClock(new Date(tsSeconds * 1000), opts);
}

export function formatIstTimeFromMs(tsMs?: number | null, suffix = true): string {
  if (tsMs == null || !Number.isFinite(tsMs)) return "—";
  return formatClock(new Date(tsMs), { suffix });
}

export function formatIstIsoTime(iso?: string | null, suffix = true): string {
  if (!iso) return "—";
  return formatClock(new Date(iso), { suffix });
}

export function formatIstIsoDateTime(iso?: string | null, suffix = true): string {
  if (!iso) return "—";
  return formatDateTime(new Date(iso), suffix);
}
