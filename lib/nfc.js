// A scan selects an explicit action from the locked current state.
export function nfcAction(kind,entry,pauses=[]) {
  if(kind==='work') return !entry.check_in?'checkin':!entry.check_out?'checkout':null;
  if(kind==='pause' && entry.check_in && !entry.check_out)
    return pauses.some(p=>p.start&&!p.end)?'break-end':'break-start';
  return null;
}
export function recentBooking(entry,pauses=[],now=Date.now(),windowMs=15000) {
  return [entry.check_in,entry.check_out,...pauses.flatMap(p=>[p.start,p.end])]
    .filter(Boolean).some(value=>{const time=new Date(value).getTime();return time<=now && now-time<windowMs;});
}
// An unconfirmed shortfall is not an actual break or a wage deduction.
export function pauseShortfall(workMinutes,breakMinutes,minimum=30) {
  if(!Number.isFinite(workMinutes)||workMinutes<=0) return 0;
  const legal=workMinutes-breakMinutes>540?45:workMinutes-breakMinutes>360?30:0;
  return Math.max(0,Math.min(workMinutes,Math.max(minimum,legal))-Math.max(0,breakMinutes));
}
