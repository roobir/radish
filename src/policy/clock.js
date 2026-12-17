// The time.hour and time.weekday values policy conditions see. With no time zone set they come
// from the server clock (the container's TZ, UTC in the scratch image), exactly as before 0.1.8;
// with an IANA zone from Settings (e.g. Asia/Dubai) they come from Node's built-in time-zone
// data, which works without tzdata in the image.

export function isTimeZone(name) {
  try {
    new Intl.DateTimeFormat('en-US', { timeZone: name });
    return true;
  } catch {
    return false;
  }
}

// Returns {hour: 0-23, weekday: 'mon'..'sun'}.
export function timeOf(date = new Date(), timeZone = '') {
  if (!timeZone) {
    return { hour: date.getHours(), weekday: date.toLocaleDateString('en-US', { weekday: 'short' }).toLowerCase() };
  }
  const parts = new Intl.DateTimeFormat('en-US', { timeZone, hour: 'numeric', hourCycle: 'h23', weekday: 'short' }).formatToParts(date);
  const part = (type) => parts.find((item) => item.type === type)?.value ?? '';
  return { hour: Number(part('hour')), weekday: part('weekday').toLowerCase() };
}
