import { z } from 'zod';

import { TRAFFIC_RESETS, type TrafficResetCycle } from './traffic-reset';

// A client can arrive independently or inside a protocol's settings.clients.
// Keep missing wire fields missing, including on older inbound exports.
export const ClientScheduleSchema = z.object({
  reset: z.number().optional(),
  resetDay: z.number().optional(),
  resetWeekday: z.number().optional(),
  resetMax: z.number().optional(),
  renewalTime: z.string().optional(),
  keepTrafficOnRenew: z.boolean().nullish(),
  trafficReset: z.string().optional(),
  trafficResetDay: z.number().optional(),
  trafficResetTime: z.string().optional(),
});

export const InboundClientScheduleSchema = ClientScheduleSchema.extend({
  reset: z.number().int().min(0).default(0),
});

export const ClientScheduleFormSchema = z.object({
  reset: z.number().int().min(0),
  resetDay: z.number().int().min(0).max(31),
  resetWeekday: z.number().int().min(0).max(7),
  resetMax: z.number().int().min(0),
  renewalTime: z.union([z.literal(''), z.iso.time({ precision: 0 })], {
    error: 'pages.clients.renewalTime',
  }),
  keepTrafficOnRenew: z.boolean(),
  trafficReset: z.enum(TRAFFIC_RESETS),
  trafficResetDay: z.number().int().min(1).max(31),
  trafficResetTime: z.iso.time({ precision: 0, error: 'pages.clients.resetTime' }),
});

// Empty interval clocks keep 24-hour steps. Explicit midnight is a calendar schedule.
export function renewalClock(time: string | undefined, calendar: boolean) {
  return time || (calendar ? '00:00:00' : '');
}

export function clientSchedule(source: z.infer<typeof ClientScheduleSchema> = {}) {
  const time = source.trafficResetTime || '00:00:00';
  return {
    reset: Number(source.reset) || 0,
    resetDay: Number(source.resetDay) || 0,
    resetWeekday: Number(source.resetWeekday) || 0,
    resetMax: Number(source.resetMax) || 0,
    renewalTime: renewalClock(source.renewalTime, !!(source.resetDay || source.resetWeekday)),
    keepTrafficOnRenew: source.keepTrafficOnRenew ?? false,
    trafficReset: (source.trafficReset || 'never') as TrafficResetCycle,
    trafficResetDay: Number(source.trafficResetDay) || 1,
    trafficResetTime: source.trafficReset === 'hourly' ? '00' + time.slice(2) : time,
  };
}
